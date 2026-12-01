using System;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace MSIRiskAnalyzer;

// 현재 실행 보안 토큰의 읽기 전용 분석
public static class WindowsTokenAnalyzer
{
    private const int ErrorInsufficientBuffer = 122;
    private const int MaximumBufferSize = 1024 * 1024;

    // Windows TOKEN_INFORMATION_CLASS 값
    private enum TokenInformationClass
    {
        TokenType = 8,
        TokenElevationType = 18,
        TokenElevation = 20,
        TokenIntegrityLevel = 25
    }

    // 토큰 정보를 조회하는 Windows API
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        TokenInformationClass tokenInformationClass,
        IntPtr tokenInformation,
        int tokenInformationLength,
        out int returnLength);

    // 현재 실행 보안 컨텍스트 분석
    public static WindowsTokenResult AnalyzeCurrent()
    {
        var result = new WindowsTokenResult();

        result.Limitations.Add(
            "현재 실행 보안 컨텍스트의 토큰만 조회합니다.");

        result.Limitations.Add(
            "스레드 가장 토큰이 존재하는 경우 해당 컨텍스트가 사용될 수 있습니다.");

        result.Limitations.Add(
            "관리자 여부는 현재 토큰에서 활성화된 관리자 권한을 의미합니다.");

        result.Limitations.Add(
            "일반 사용자 후보 분류는 실제 계정 유형의 확정을 의미하지 않습니다.");

        result.Limitations.Add(
            "그룹 속성 및 제한 SID 분석은 후속 단계에서 수행합니다.");

        result.Limitations.Add(
            "실제 파일 접근 권한은 검사하지 않습니다.");

        result.Limitations.Add(
            "토큰의 권한, 그룹 및 속성을 변경하지 않습니다.");

        try
        {
            // 현재 실행 컨텍스트의 토큰 사용
            using WindowsIdentity identity =
                WindowsIdentity.GetCurrent();

            var principal = new WindowsPrincipal(identity);

            result.CurrentUser = identity.Name;
            result.UserSid = identity.User?.Value ?? "";

            result.IsSystem = identity.IsSystem;

            result.IsAdministrator = principal.IsInRole(
                WindowsBuiltInRole.Administrator);

            result.IdentityVerified =
                !string.IsNullOrWhiteSpace(result.UserSid);

            if (!result.IdentityVerified)
            {
                result.Errors.Add(
                    "현재 사용자 SID를 확인하지 못했습니다.");
            }

            SafeAccessTokenHandle token = identity.AccessToken;

            // 토큰 유형 확인
            try
            {
                int value = ReadTokenInteger(
                    token,
                    TokenInformationClass.TokenType);

                result.TokenKind = value switch
                {
                    1 => WindowsTokenKind.Primary,
                    2 => WindowsTokenKind.Impersonation,
                    _ => WindowsTokenKind.Unknown
                };

                result.TokenTypeVerified =
                    result.TokenKind != WindowsTokenKind.Unknown;

                if (!result.TokenTypeVerified)
                {
                    result.Errors.Add(
                        $"알 수 없는 토큰 유형: {value}");
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add(
                    $"TokenType: {ex.Message}");
            }

            // 현재 토큰의 권한 상승 여부 확인
            try
            {
                int value = ReadTokenElevation(token);

                if (value != 0 && value != 1)
                {
                    throw new InvalidOperationException(
                        "잘못된 권한 상승 정보입니다.");
                }

                result.IsElevated = value != 0;
                result.ElevationVerified = true;
            }
            catch (Exception ex)
            {
                result.Errors.Add(
                    $"TokenElevation: {ex.Message}");
            }

            // UAC 토큰 유형 확인
            try
            {
                int value = ReadTokenInteger(
                    token,
                    TokenInformationClass.TokenElevationType);

                result.ElevationKind = value switch
                {
                    1 => WindowsTokenElevationKind.Default,
                    2 => WindowsTokenElevationKind.Full,
                    3 => WindowsTokenElevationKind.Limited,
                    _ => WindowsTokenElevationKind.Unknown
                };

                result.ElevationTypeVerified =
                    result.ElevationKind !=
                        WindowsTokenElevationKind.Unknown;

                if (!result.ElevationTypeVerified)
                {
                    result.Errors.Add(
                        $"알 수 없는 UAC 토큰 유형: {value}");
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add(
                    $"TokenElevationType: {ex.Message}");
            }

            // 토큰 무결성 수준 확인
            try
            {
                string sid = ReadIntegritySid(token);

                result.IntegritySid = sid;

                if (!sid.StartsWith(
                    "S-1-16-",
                    StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        "무결성 SID 형식이 올바르지 않습니다.");
                }

                string ridText = sid.Substring("S-1-16-".Length);

                if (!uint.TryParse(
                    ridText,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out uint rid))
                {
                    throw new InvalidOperationException(
                        "무결성 RID를 해석하지 못했습니다.");
                }

                result.IntegrityRid = rid;
                result.IntegrityKind = ClassifyIntegrity(rid);
                result.IntegrityVerified = true;
            }
            catch (Exception ex)
            {
                result.Errors.Add(
                    $"TokenIntegrityLevel: {ex.Message}");
            }

            // 모든 필수 토큰 정보가 확인된 경우에만 분류
            bool completed =
                result.IdentityVerified &&
                result.TokenTypeVerified &&
                result.ElevationVerified &&
                result.ElevationTypeVerified &&
                result.IntegrityVerified &&
                result.Errors.Count == 0;

            result.Status = completed
                ? WindowsTokenAnalysisStatus.Completed
                : WindowsTokenAnalysisStatus.Partial;

            if (completed)
            {
                result.ContextKind = ClassifyContext(result);

                result.IsStandardUserCandidate =
                    result.ContextKind ==
                        WindowsSecurityContextKind.StandardUserCandidate;
            }

            result.Reason = completed
                ? "현재 사용자 보안 토큰 분석을 완료했습니다."
                : "일부 보안 토큰 정보를 확인하지 못했습니다.";

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                WindowsTokenAnalysisStatus.Failed;

            result.Reason = ex.Message;
            result.Errors.Add(ex.Message);

            return result;
        }
    }

    // 무결성 RID 범위에 따른 수준 분류
    public static WindowsIntegrityKind ClassifyIntegrity(
        uint rid)
    {
        if (rid < 0x1000)
            return WindowsIntegrityKind.Untrusted;

        if (rid < 0x2000)
            return WindowsIntegrityKind.Low;

        if (rid < 0x2100)
            return WindowsIntegrityKind.Medium;

        if (rid < 0x3000)
            return WindowsIntegrityKind.MediumPlus;

        if (rid < 0x4000)
            return WindowsIntegrityKind.High;

        if (rid < 0x5000)
            return WindowsIntegrityKind.System;

        return WindowsIntegrityKind.Protected;
    }

    // 실제 조회된 정보를 기반으로 실행 컨텍스트 분류
    public static WindowsSecurityContextKind ClassifyContext(
        WindowsTokenResult? result)
    {
        if (result == null ||
            result.Status != WindowsTokenAnalysisStatus.Completed ||
            !result.IdentityVerified ||
            !result.TokenTypeVerified ||
            !result.ElevationVerified ||
            !result.ElevationTypeVerified ||
            !result.IntegrityVerified ||
            !result.IsAdministrator.HasValue ||
            !result.IsSystem.HasValue ||
            !result.IsElevated.HasValue)
        {
            return WindowsSecurityContextKind.Unknown;
        }

        // 가장 컨텍스트는 일반 사용자 검사에서 분리
        if (result.TokenKind ==
            WindowsTokenKind.Impersonation)
        {
            return WindowsSecurityContextKind.ImpersonationContext;
        }

        if (result.TokenKind != WindowsTokenKind.Primary)
        {
            return WindowsSecurityContextKind.Unknown;
        }

        if (result.IsSystem == true)
        {
            return WindowsSecurityContextKind.System;
        }

        if (result.UserSid == "S-1-5-19" ||
            result.UserSid == "S-1-5-20")
        {
            return WindowsSecurityContextKind.ServiceAccount;
        }

        // UAC 제한 관리자 토큰은 일반 사용자와 구분
        if (result.ElevationKind ==
            WindowsTokenElevationKind.Limited)
        {
            return WindowsSecurityContextKind.FilteredAdministrator;
        }

        if (result.IsAdministrator == true)
        {
            return result.IsElevated == true
                ? WindowsSecurityContextKind.ElevatedAdministrator
                : WindowsSecurityContextKind.Administrator;
        }

        if (result.IsElevated == true ||
            result.ElevationKind ==
                WindowsTokenElevationKind.Full)
        {
            return WindowsSecurityContextKind.OtherElevatedContext;
        }

        // 일반적인 중간 무결성 사용자 토큰만 후보로 분류
        if (result.IsAdministrator == false &&
            result.IsSystem == false &&
            result.IsElevated == false &&
            result.ElevationKind ==
                WindowsTokenElevationKind.Default &&
            result.IntegrityKind ==
                WindowsIntegrityKind.Medium)
        {
            return WindowsSecurityContextKind.StandardUserCandidate;
        }

        return WindowsSecurityContextKind.OtherContext;
    }

    // TOKEN_ELEVATION 구조체를 고정 크기로 직접 조회
    private static int ReadTokenElevation(
        SafeAccessTokenHandle token)
    {
        const int bufferSize = sizeof(uint);

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);

        try
        {
            Marshal.WriteInt32(buffer, 0);

            bool success = GetTokenInformation(
                token,
                TokenInformationClass.TokenElevation,
                buffer,
                bufferSize,
                out int returnedLength);

            if (!success)
            {
                int error = Marshal.GetLastWin32Error();

                throw new InvalidOperationException(
                    $"TokenElevation 조회 실패: " +
                    $"Win32Error={error}, " +
                    $"BufferSize={bufferSize}, " +
                    $"ReturnedLength={returnedLength}",
                    new Win32Exception(error));
            }

            if (returnedLength != bufferSize)
            {
                throw new InvalidOperationException(
                    $"TokenElevation 반환 길이 오류: " +
                    $"Expected={bufferSize}, " +
                    $"Actual={returnedLength}");
            }

            return Marshal.ReadInt32(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // 정수형 토큰 정보 조회
    private static int ReadTokenInteger(
        SafeAccessTokenHandle token,
        TokenInformationClass informationClass)
    {
        return ReadTokenBuffer(
            token,
            informationClass,
            (buffer, length) =>
            {
                if (length < sizeof(int))
                {
                    throw new InvalidOperationException(
                        "토큰 정보의 길이가 부족합니다.");
                }

                return Marshal.ReadInt32(buffer);
            });
    }

    // TOKEN_MANDATORY_LABEL 구조체의 SID 조회
    private static string ReadIntegritySid(
        SafeAccessTokenHandle token)
    {
        return ReadTokenBuffer(
            token,
            TokenInformationClass.TokenIntegrityLevel,
            (buffer, length) =>
            {
                int minimumSize = IntPtr.Size == 8 ? 16 : 8;

                if (length < minimumSize)
                {
                    throw new InvalidOperationException(
                        "무결성 토큰 정보의 길이가 부족합니다.");
                }

                IntPtr sidPointer = Marshal.ReadIntPtr(buffer);

                if (sidPointer == IntPtr.Zero)
                {
                    throw new InvalidOperationException(
                        "무결성 SID가 없습니다.");
                }

                // SID 포인터가 조회된 버퍼 내부에 있는지 확인
                long offset =
                    sidPointer.ToInt64() - buffer.ToInt64();

                if (offset < minimumSize ||
                    offset > length - 8)
                {
                    throw new InvalidOperationException(
                        "무결성 SID의 위치가 올바르지 않습니다.");
                }

                int subAuthorityCount =
                    Marshal.ReadByte(sidPointer, 1);

                int sidLength = 8 + subAuthorityCount * 4;

                if (subAuthorityCount > 15 ||
                    offset + sidLength > length)
                {
                    throw new InvalidOperationException(
                        "무결성 SID의 길이가 올바르지 않습니다.");
                }

                byte[] sidBytes = new byte[sidLength];

                Marshal.Copy(
                    sidPointer,
                    sidBytes,
                    0,
                    sidLength);

                return new SecurityIdentifier(
                    sidBytes, 0).Value;
            });
    }

    // 토큰 정보 버퍼 할당 및 안전한 해제
    private static T ReadTokenBuffer<T>(
        SafeAccessTokenHandle token,
        TokenInformationClass informationClass,
        Func<IntPtr, int, T> reader)
    {
        if (token.IsInvalid || token.IsClosed)
        {
            throw new InvalidOperationException(
                "유효하지 않은 토큰 핸들입니다.");
        }

        // 필요한 버퍼 크기 조회
        bool firstResult = GetTokenInformation(
            token,
            informationClass,
            IntPtr.Zero,
            0,
            out int requiredLength);

        int firstError = Marshal.GetLastWin32Error();

        if (!firstResult &&
            firstError != ErrorInsufficientBuffer)
        {
            throw new Win32Exception(firstError);
        }

        if (requiredLength <= 0 ||
            requiredLength > MaximumBufferSize)
        {
            throw new InvalidOperationException(
                "토큰 정보 버퍼 크기가 허용 범위를 벗어났습니다.");
        }

        IntPtr buffer =
            Marshal.AllocHGlobal(requiredLength);

        try
        {
            // 실제 토큰 정보 조회
            bool success = GetTokenInformation(
                token,
                informationClass,
                buffer,
                requiredLength,
                out int returnedLength);

            if (!success)
            {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error());
            }

            if (returnedLength <= 0 ||
                returnedLength > requiredLength)
            {
                throw new InvalidOperationException(
                    "반환된 토큰 정보 길이가 올바르지 않습니다.");
            }

            return reader(buffer, returnedLength);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}
