using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace MSIRiskAnalyzer;

// 현재 실행 토큰의 그룹 정보를 읽기 전용으로 분석
public static class WindowsTokenGroupAnalyzer
{
    private const int ErrorInsufficientBuffer = 122;

    private const int MaximumBufferSize = 1024 * 1024;

    private const int MaximumGroupCount = 16384;

    private const uint KnownAttributeMask = 0xE000007F;

    // Windows TOKEN_INFORMATION_CLASS 값
    private enum TokenInformationClass
    {
        TokenGroups = 2,
        TokenRestrictedSids = 11
    }

    // Windows SID_AND_ATTRIBUTES 구조체
    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    // 첫 번째 그룹의 정렬 위치 계산에 사용하는 구조체
    [StructLayout(LayoutKind.Sequential)]
    private struct TokenGroupsHeader
    {
        public uint GroupCount;
        public SidAndAttributes FirstGroup;
    }

    // 토큰 정보 조회 API
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        TokenInformationClass tokenInformationClass,
        IntPtr tokenInformation,
        int tokenInformationLength,
        out int returnLength);

    // 현재 실행 컨텍스트의 사용자 그룹 분석
    public static WindowsTokenGroupResult AnalyzeCurrent()
    {
        var result = new WindowsTokenGroupResult();

        result.Limitations.Add(
            "현재 실행 보안 토큰에 포함된 그룹만 조회합니다.");

        result.Limitations.Add(
            "계정 데이터베이스의 전체 그룹 소속을 조회하지 않습니다.");

        result.Limitations.Add(
            "Enabled 그룹은 실제 접근 허용을 확정하지 않습니다.");

        result.Limitations.Add(
            "DenyOnly 그룹은 접근 거부 검사에 사용될 수 있습니다.");

        result.Limitations.Add(
            "제한 SID 목록은 일반 그룹 목록과 별도로 분석합니다.");

        result.Limitations.Add(
            "제한 SID가 없다는 사실만으로 제한 토큰이 아님을 확정하지 않습니다.");

        result.Limitations.Add(
            "그룹 속성 분석은 Windows 접근 검사 결과를 대체하지 않습니다.");

        result.Limitations.Add(
            "토큰의 그룹, 특권 및 속성을 변경하지 않습니다.");

        try
        {
            // 동일한 현재 실행 토큰에서 그룹과 제한 SID 조회
            using WindowsIdentity identity =
                WindowsIdentity.GetCurrent();

            result.CurrentUser = identity.Name;
            result.UserSid = identity.User?.Value ?? "";

            result.IdentityVerified =
                !string.IsNullOrWhiteSpace(result.UserSid);

            if (!result.IdentityVerified)
            {
                result.Errors.Add(
                    "현재 사용자 SID를 확인하지 못했습니다.");
            }

            SafeAccessTokenHandle token =
                identity.AccessToken;

            // 일반 토큰 그룹 조회
            try
            {
                result.Groups.AddRange(
                    ReadGroups(
                        token,
                        TokenInformationClass.TokenGroups,
                        WindowsTokenGroupSource.TokenGroups));

                result.TokenGroupsVerified = true;
            }
            catch (Exception ex)
            {
                result.Errors.Add(
                    $"TokenGroups: {ex.Message}");
            }

            // 제한 SID 목록 조회
            try
            {
                result.RestrictedSids.AddRange(
                    ReadGroups(
                        token,
                        TokenInformationClass.TokenRestrictedSids,
                        WindowsTokenGroupSource.RestrictedSids));

                result.RestrictedSidsVerified = true;
            }
            catch (Exception ex)
            {
                result.Errors.Add(
                    $"TokenRestrictedSids: {ex.Message}");
            }

            // 일반 그룹 및 제한 SID 집계
            Summarize(result);

            result.TokenGroupMembershipVerified =
                result.IdentityVerified &&
                result.TokenGroupsVerified &&
                result.Groups.All(x => x.SidVerified);

            bool completed =
                result.IdentityVerified &&
                result.TokenGroupsVerified &&
                result.RestrictedSidsVerified &&
                result.Groups.All(x => x.SidVerified) &&
                result.RestrictedSids.All(x => x.SidVerified) &&
                result.UnknownAttributeGroupCount == 0 &&
                result.ConflictingAttributeGroupCount == 0 &&
                result.Errors.Count == 0;

            if (completed)
            {
                result.Status =
                    WindowsTokenGroupAnalysisStatus.Completed;

                result.Reason =
                    "현재 토큰의 그룹 및 제한 SID 분석을 완료했습니다.";
            }
            else if (result.TokenGroupsVerified ||
                     result.RestrictedSidsVerified)
            {
                result.Status =
                    WindowsTokenGroupAnalysisStatus.Partial;

                result.Reason =
                    "일부 그룹 정보를 확인하지 못했거나 미지원 속성이 존재합니다.";
            }
            else
            {
                result.Status =
                    WindowsTokenGroupAnalysisStatus.Failed;

                result.Reason =
                    "토큰 그룹 정보를 조회하지 못했습니다.";
            }

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                WindowsTokenGroupAnalysisStatus.Failed;

            result.Reason = ex.Message;
            result.Errors.Add(ex.Message);

            return result;
        }
    }

    // 개별 SID 및 그룹 속성 해석
    public static WindowsTokenGroupInfo AnalyzeGroup(
        string? sid,
        uint attributes,
        WindowsTokenGroupSource source)
    {
        var result = new WindowsTokenGroupInfo
        {
            Sid = sid ?? "",
            Source = source,
            OriginalAttributes = attributes,
            Attributes =
                (WindowsTokenGroupAttributes)attributes
        };

        // 기존 SID 분류 모듈 재사용
        result.PrincipalKind =
            AclPrincipalAnalyzer.ClassifySid(sid);

        result.SidVerified =
            result.PrincipalKind != AclPrincipalKind.Invalid;

        result.IsBroadUserGroup =
            AclPrincipalAnalyzer.IsBroadUserGroup(
                result.PrincipalKind);

        // 그룹별 원본 속성 해석
        result.IsMandatory = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.Mandatory);

        result.IsEnabledByDefault = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.EnabledByDefault);

        result.IsEnabled = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.Enabled);

        result.IsOwner = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.Owner);

        result.IsDenyOnly = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.DenyOnly);

        result.IsIntegrity = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.Integrity);

        result.IsIntegrityEnabled = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.IntegrityEnabled);

        result.IsLogonId = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.LogonId);

        result.IsResource = HasFlag(
            attributes,
            WindowsTokenGroupAttributes.Resource);

        // 알려지지 않은 속성 비트 보존
        result.UnknownAttributeBits =
            attributes & ~KnownAttributeMask;

        // LogonId는 상위 두 비트가 모두 설정되어야 함
        uint logonMask =
            (uint)WindowsTokenGroupAttributes.LogonId;

        uint logonBits = attributes & logonMask;

        if (logonBits != 0 && logonBits != logonMask)
        {
            result.UnknownAttributeBits |= logonBits;
        }

        // 활성화와 거부 전용 속성의 비정상 중첩 식별
        result.HasConflictingAttributes =
            result.IsDenyOnly &&
            (result.IsEnabled ||
             result.IsEnabledByDefault);

        return result;
    }

    // 그룹 속성 비트 확인
    private static bool HasFlag(
        uint attributes,
        WindowsTokenGroupAttributes flag)
    {
        uint mask = (uint)flag;

        return mask != 0 &&
            (attributes & mask) == mask;
    }

    // 분석 결과 집계
    private static void Summarize(
        WindowsTokenGroupResult result)
    {
        // 일반 그룹 집계에서 제한 SID는 제외
        result.EnabledGroupCount =
            result.Groups.Count(x =>
                x.IsEnabled && !x.IsDenyOnly);

        result.DenyOnlyGroupCount =
            result.Groups.Count(x => x.IsDenyOnly);

        result.DisabledGroupCount =
            result.Groups.Count(x =>
                !x.IsEnabled && !x.IsDenyOnly);

        result.BroadUserGroupCount =
            result.Groups.Count(x => x.IsBroadUserGroup);

        // 미지원 및 충돌 속성은 두 목록 모두 확인
        var allGroups =
            result.Groups.Concat(result.RestrictedSids);

        result.UnknownAttributeGroupCount =
            allGroups.Count(x =>
                x.UnknownAttributeBits != 0);

        result.ConflictingAttributeGroupCount =
            allGroups.Count(x =>
                x.HasConflictingAttributes);
    }

    // 토큰 그룹 목록 조회
    private static List<WindowsTokenGroupInfo> ReadGroups(
        SafeAccessTokenHandle token,
        TokenInformationClass informationClass,
        WindowsTokenGroupSource source)
    {
        if (token.IsInvalid || token.IsClosed)
        {
            throw new InvalidOperationException(
                "유효하지 않은 토큰 핸들입니다.");
        }

        // 필요한 버퍼 크기 확인
        bool firstSuccess = GetTokenInformation(
            token,
            informationClass,
            IntPtr.Zero,
            0,
            out int requiredLength);

        int firstError = Marshal.GetLastWin32Error();

        if (!firstSuccess &&
            firstError != ErrorInsufficientBuffer)
        {
            throw new InvalidOperationException(
                $"버퍼 크기 조회 실패: Win32Error={firstError}, " +
                $"RequiredLength={requiredLength}",
                new Win32Exception(firstError));
        }

        if (requiredLength < sizeof(uint) ||
            requiredLength > MaximumBufferSize)
        {
            throw new InvalidOperationException(
                "토큰 그룹 버퍼 크기가 허용 범위를 벗어났습니다.");
        }

        IntPtr buffer =
            Marshal.AllocHGlobal(requiredLength);

        try
        {
            bool success = GetTokenInformation(
                token,
                informationClass,
                buffer,
                requiredLength,
                out int returnedLength);

            if (!success)
            {
                int error = Marshal.GetLastWin32Error();

                throw new InvalidOperationException(
                    $"그룹 조회 실패: Win32Error={error}, " +
                    $"BufferSize={requiredLength}, " +
                    $"ReturnedLength={returnedLength}",
                    new Win32Exception(error));
            }

            if (returnedLength < sizeof(uint) ||
                returnedLength > requiredLength)
            {
                throw new InvalidOperationException(
                    "반환된 토큰 그룹 정보 길이가 올바르지 않습니다.");
            }

            return ParseGroups(
                buffer,
                returnedLength,
                source);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // TOKEN_GROUPS 구조체 및 가변 길이 그룹 배열 해석
    private static List<WindowsTokenGroupInfo> ParseGroups(
        IntPtr buffer,
        int length,
        WindowsTokenGroupSource source)
    {
        uint groupCount =
            unchecked((uint)Marshal.ReadInt32(buffer));

        if (groupCount > MaximumGroupCount)
        {
            throw new InvalidOperationException(
                "토큰 그룹 개수가 분석 제한을 초과했습니다.");
        }

        var groups = new List<WindowsTokenGroupInfo>();

        // 제한 SID가 없는 정상적인 빈 목록 처리
        if (groupCount == 0)
        {
            return groups;
        }

        // 32비트 및 64비트 구조체 정렬 차이 반영
        int firstGroupOffset =
            Marshal.OffsetOf<TokenGroupsHeader>(
                nameof(TokenGroupsHeader.FirstGroup)).ToInt32();

        int entrySize =
            Marshal.SizeOf<SidAndAttributes>();

        long arrayEnd =
            firstGroupOffset +
            (long)groupCount * entrySize;

        if (arrayEnd > length)
        {
            throw new InvalidOperationException(
                "토큰 그룹 배열의 길이가 올바르지 않습니다.");
        }

        for (int i = 0; i < (int)groupCount; i++)
        {
            int offset =
                firstGroupOffset + i * entrySize;

            IntPtr entryPointer =
                IntPtr.Add(buffer, offset);

            SidAndAttributes entry =
                Marshal.PtrToStructure<SidAndAttributes>(
                    entryPointer);

            // SID 포인터 및 길이 검증 후 관리 코드로 복사
            string sid = ReadSid(
                buffer,
                length,
                entry.Sid,
                arrayEnd);

            groups.Add(
                AnalyzeGroup(
                    sid,
                    entry.Attributes,
                    source));
        }

        return groups;
    }

    // 버퍼 내부 SID의 위치 및 길이 검증
    private static string ReadSid(
        IntPtr buffer,
        int length,
        IntPtr sidPointer,
        long minimumOffset)
    {
        if (sidPointer == IntPtr.Zero)
        {
            throw new InvalidOperationException(
                "그룹 SID 포인터가 없습니다.");
        }

        long offset =
            sidPointer.ToInt64() - buffer.ToInt64();

        if (offset < minimumOffset ||
            offset > length - 8)
        {
            throw new InvalidOperationException(
                "그룹 SID 위치가 올바르지 않습니다.");
        }

        int revision =
            Marshal.ReadByte(sidPointer, 0);

        int subAuthorityCount =
            Marshal.ReadByte(sidPointer, 1);

        if (revision != 1 ||
            subAuthorityCount > 15)
        {
            throw new InvalidOperationException(
                "그룹 SID 구조가 올바르지 않습니다.");
        }

        int sidLength =
            8 + subAuthorityCount * 4;

        if (offset + sidLength > length)
        {
            throw new InvalidOperationException(
                "그룹 SID 길이가 버퍼 범위를 벗어났습니다.");
        }

        byte[] sidBytes = new byte[sidLength];

        Marshal.Copy(
            sidPointer,
            sidBytes,
            0,
            sidLength);

        return new SecurityIdentifier(
            sidBytes, 0).Value;
    }
}
