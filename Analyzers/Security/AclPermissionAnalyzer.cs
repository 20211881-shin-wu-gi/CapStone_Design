using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace MSIRiskAnalyzer;

// 파일 및 디렉터리 ACL의 개별 권한 근거를 분석하는 모듈
public static class AclPermissionAnalyzer
{

    // ACL 분석 호출 횟수 및 누적 소요 시간 기록
    private static long _aclAnalysisCalls;
    private static long _aclAnalysisTicks;

    // 실제 ACL 결과를 저장하지 않고 호출 키만 집계
    private static readonly
        System.Collections.Concurrent.ConcurrentDictionary<string, byte>
        _observedAclKeys = new(System.StringComparer.Ordinal);

    private static long _duplicateAclCalls;

    public static int UniqueAclKeys =>
        _observedAclKeys.Count;

    public static long DuplicateAclCalls =>
        System.Threading.Interlocked.Read(
            ref _duplicateAclCalls);


    public static long AclAnalysisCalls =>
        System.Threading.Interlocked.Read(
            ref _aclAnalysisCalls);

    public static double AclAnalysisElapsedMilliseconds =>
        System.Threading.Interlocked.Read(
            ref _aclAnalysisTicks) * 1000.0 /
        System.Diagnostics.Stopwatch.Frequency;

    // 기존 ACL 분석 로직을 변경하지 않고 성능만 계측
    private static AclPermissionResult AnalyzeMeasured(
        string path,
        AclObjectKind objectKind)
    {
        // 진단 모드가 아닌 경우 기존 분석을 그대로 수행
        if (Environment.GetEnvironmentVariable(
                "MSI_ANALYZER_ACL_DIAGNOSTICS") != "1")
        {
            return Analyze(path, objectKind);
        }


        // 경로와 객체 유형이 동일한 호출을 집계
        string observationKey =
            objectKind.ToString() + "|" + path;

        if (!_observedAclKeys.TryAdd(observationKey, 0))
        {
            System.Threading.Interlocked.Increment(
                ref _duplicateAclCalls);
        }

        long start =
            System.Diagnostics.Stopwatch.GetTimestamp();

        try
        {
            return Analyze(path, objectKind);
        }
        finally
        {
            long elapsed =
                System.Diagnostics.Stopwatch.GetTimestamp()
                - start;

            long calls =
                System.Threading.Interlocked.Increment(
                    ref _aclAnalysisCalls);

            System.Threading.Interlocked.Add(
                ref _aclAnalysisTicks, elapsed);

            // 경로 및 ACL 원문은 출력하지 않음
            Console.WriteLine(
                $"[ACL PERF] Calls={calls}, " +
                $"ElapsedMs={AclAnalysisElapsedMilliseconds:F3}, " +
                $"UniqueKeys={UniqueAclKeys}, " +
                $"DuplicateCalls={DuplicateAclCalls}");
        }
    }


    // 대표적인 일반 사용자 그룹 SID
    private static readonly string[] BroadGroupSids =
    {
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-545"
    };

    // 파일 객체에 적용되는 개별 권한 정의
    private static readonly
        (AclPermissionKind Kind, FileSystemRights Rights)[]
        FilePermissions =
    {
        (AclPermissionKind.ReadData,
            FileSystemRights.ReadData),

        (AclPermissionKind.WriteData,
            FileSystemRights.WriteData),

        (AclPermissionKind.AppendData,
            FileSystemRights.AppendData),

        (AclPermissionKind.ExecuteFile,
            FileSystemRights.ExecuteFile),

        (AclPermissionKind.WriteAttributes,
            FileSystemRights.WriteAttributes),

        (AclPermissionKind.WriteExtendedAttributes,
            FileSystemRights.WriteExtendedAttributes),

        (AclPermissionKind.Delete,
            FileSystemRights.Delete),

        (AclPermissionKind.ChangePermissions,
            FileSystemRights.ChangePermissions),

        (AclPermissionKind.TakeOwnership,
            FileSystemRights.TakeOwnership),

        (AclPermissionKind.ReadPermissions,
            FileSystemRights.ReadPermissions)
    };

    // 디렉터리 객체에 적용되는 개별 권한 정의
    private static readonly
        (AclPermissionKind Kind, FileSystemRights Rights)[]
        DirectoryPermissions =
    {
        (AclPermissionKind.ListDirectory,
            FileSystemRights.ListDirectory),

        (AclPermissionKind.CreateFiles,
            FileSystemRights.CreateFiles),

        (AclPermissionKind.CreateDirectories,
            FileSystemRights.CreateDirectories),

        (AclPermissionKind.Traverse,
            FileSystemRights.Traverse),

        (AclPermissionKind.WriteAttributes,
            FileSystemRights.WriteAttributes),

        (AclPermissionKind.WriteExtendedAttributes,
            FileSystemRights.WriteExtendedAttributes),

        (AclPermissionKind.Delete,
            FileSystemRights.Delete),

        (AclPermissionKind.DeleteSubdirectoriesAndFiles,
            FileSystemRights.DeleteSubdirectoriesAndFiles),

        (AclPermissionKind.ChangePermissions,
            FileSystemRights.ChangePermissions),

        (AclPermissionKind.TakeOwnership,
            FileSystemRights.TakeOwnership),

        (AclPermissionKind.ReadPermissions,
            FileSystemRights.ReadPermissions)
    };

    // 기존 파일 ACL 분석 진입점 유지
    public static AclPermissionResult AnalyzeFile(string path)
    {
        return AnalyzeMeasured(path, AclObjectKind.File);
    }

    // 디렉터리 ACL 분석 진입점
    public static AclPermissionResult AnalyzeDirectory(string path)
    {
        return AnalyzeMeasured(path, AclObjectKind.Directory);
    }

    // 파일 및 디렉터리 공통 ACL 분석
    private static AclPermissionResult Analyze(
        string path,
        AclObjectKind objectKind)
    {
        var result = new AclPermissionResult
        {
            TargetPath = path ?? "",
            ObjectKind = objectKind
        };

        var definitions =
            objectKind == AclObjectKind.Directory
                ? DirectoryPermissions
                : FilePermissions;

        foreach (var definition in definitions)
        {
            result.Permissions.Add(new AclPermissionEvidence
            {
                Permission = definition.Kind,
                RequiredRights = definition.Rights
            });
        }

        result.Limitations.Add(
            "대표 사용자 그룹의 ACL 근거만 평가합니다.");

        result.Limitations.Add(
            "ACL 근거는 실제 사용자 토큰의 접근 권한을 확정하지 않습니다.");

        result.Limitations.Add(
            "파일 및 디렉터리의 생성, 변경, 삭제 및 교체를 수행하지 않습니다.");

        try
        {
            // 유효하지 않은 경로는 파일 시스템 접근 전에 제외
            if (string.IsNullOrWhiteSpace(path) ||
                !Path.IsPathFullyQualified(path))
            {
                return Fail(
                    result,
                    AclPermissionAnalysisStatus.Invalid,
                    "유효한 절대 객체 경로가 아닙니다.");
            }

            string fullPath = Path.GetFullPath(path);

            result.TargetPath = fullPath;

            // 디렉터리 경로의 불필요한 마지막 구분자 제거
            // 드라이브 루트의 구분자는 유지
            fullPath = Path.TrimEndingDirectorySeparator(fullPath);

            result.TargetPath = fullPath;

            // 로컬 드라이브 경로만 지원
            if (fullPath.Length < 3 ||
                !char.IsAsciiLetter(fullPath[0]) ||
                fullPath[1] != ':' ||
                fullPath[2] != '\\' ||
                fullPath.IndexOf(':', 2) >= 0)
            {
                return Fail(
                    result,
                    AclPermissionAnalysisStatus.Unsupported,
                    "로컬 드라이브의 일반 파일 및 디렉터리 경로만 지원합니다.");
            }

            // 네트워크 드라이브 등은 현재 분석 범위에서 제외
            var drive = new DriveInfo(
                Path.GetPathRoot(fullPath)!);

            if (drive.DriveType != DriveType.Fixed)
            {
                return Fail(
                    result,
                    AclPermissionAnalysisStatus.Unsupported,
                    "로컬 고정 드라이브만 지원합니다.");
            }

            // 대상 객체 및 상위 경로의 재분석 지점 확인
            string? current = fullPath;
            bool isTarget = true;

            while (!string.IsNullOrEmpty(current))
            {
                FileAttributes attributes =
                    File.GetAttributes(current);

                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return Fail(
                        result,
                        AclPermissionAnalysisStatus.Unsupported,
                        "재분석 지점이 포함된 경로는 추가 검토가 필요합니다.");
                }

                if (isTarget)
                {
                    bool actualDirectory =
                        (attributes & FileAttributes.Directory) != 0;

                    bool expectedDirectory =
                        objectKind == AclObjectKind.Directory;

                    if (actualDirectory != expectedDirectory)
                    {
                        return Fail(
                            result,
                            AclPermissionAnalysisStatus.Invalid,
                            expectedDirectory
                                ? "분석 대상이 디렉터리가 아닌 파일입니다."
                                : "분석 대상이 파일이 아닌 디렉터리입니다.");
                    }
                }

                isTarget = false;

                current = Path.GetDirectoryName(current);
            }

            result.Limitations.Add(
                "경로 및 ACL 확인 사이의 상태 변경 가능성은 배제하지 못합니다.");

            // 객체 유형에 맞는 보안 설명자 조회
            const AccessControlSections sections =
                AccessControlSections.Access |
                AccessControlSections.Owner;

            FileSystemSecurity security =
                objectKind == AclObjectKind.Directory
                    ? new DirectoryInfo(fullPath)
                        .GetAccessControl(sections)
                    : new FileInfo(fullPath)
                        .GetAccessControl(sections);

            result.OwnerSid =
                security.GetOwner(
                    typeof(SecurityIdentifier))?.Value ?? "";

            result.IsAccessRuleProtected =
                security.AreAccessRulesProtected;

            result.IsAccessRuleCanonical =
                security.AreAccessRulesCanonical;

            // 원본 DACL 구조 확인
            var descriptor = new RawSecurityDescriptor(
                security.GetSecurityDescriptorBinaryForm(),
                0);

            var dacl = descriptor.DiscretionaryAcl;

            result.IsNullDacl = dacl == null;

            result.IsEmptyDacl =
                dacl != null && dacl.Count == 0;

            // NULL DACL은 일반적인 ACE 근거 분석으로 처리하지 않음
            if (result.IsNullDacl)
            {
                return Fail(
                    result,
                    AclPermissionAnalysisStatus.Unsupported,
                    "NULL DACL이 발견되어 별도 권한 검토가 필요합니다.");
            }

            // 지원하지 않는 ACE 형식 확인
            foreach (GenericAce ace in dacl!)
            {
                if (ace.AceType != AceType.AccessAllowed &&
                    ace.AceType != AceType.AccessDenied)
                {
                    result.HasUnsupportedAce = true;
                }
            }

            // 명시적 및 상속된 ACL 규칙 수집
            var rules = security.GetAccessRules(
                true,
                true,
                typeof(SecurityIdentifier));

            foreach (FileSystemAccessRule rule in rules)
            {
                uint originalMask =
                    unchecked((uint)(int)rule.FileSystemRights);

                uint mappedMask =
                    AclRightsMapper.Map(originalMask);

                string sid = rule.IdentityReference.Value;

                var info = new AclRuleInfo
                {
                    Sid = sid,

                    AccessType = rule.AccessControlType,

                    OriginalRights = rule.FileSystemRights,

                    MappedRights = (FileSystemRights)
                        unchecked((int)mappedMask),

                    OriginalMask = originalMask,

                    MappedMask = mappedMask,

                    ContainsGenericRights =
                        AclRightsMapper.ContainsGenericRights(
                            originalMask),

                    IsInherited = rule.IsInherited,

                    InheritanceFlags = rule.InheritanceFlags,

                    PropagationFlags = rule.PropagationFlags,

                    AppliesToCurrentObject =
                        (rule.PropagationFlags &
                         PropagationFlags.InheritOnly) == 0,

                    IsBroadUserGroup =
                        Array.IndexOf(BroadGroupSids, sid) >= 0
                };

                result.Rules.Add(info);
            }

            // 개별 권한별 Allow 및 Deny 근거 분리
            foreach (var permission in result.Permissions)
            {
                foreach (var rule in result.Rules)
                {
                    if (!rule.AppliesToCurrentObject ||
                        !rule.IsBroadUserGroup)
                    {
                        continue;
                    }

                    if (!AclRightsMapper.ContainsAll(
                        rule.MappedMask,
                        permission.RequiredRights))
                    {
                        continue;
                    }

                    if (rule.AccessType == AccessControlType.Allow)
                    {
                        permission.AllowRules.Add(rule);
                    }
                    else if (rule.AccessType == AccessControlType.Deny)
                    {
                        permission.DenyRules.Add(rule);
                    }
                }

                bool allow = permission.AllowRules.Count > 0;
                bool deny = permission.DenyRules.Count > 0;

                // ACL 근거 상태이며 실제 접근 허용 여부는 아님
                permission.Status = (allow, deny) switch
                {
                    (true, true) =>
                        AclPermissionStatus.Conflict,

                    (true, false) =>
                        AclPermissionStatus.AllowIndicator,

                    (false, true) =>
                        AclPermissionStatus.DenyIndicator,

                    _ =>
                        AclPermissionStatus.NotDetected
                };
            }

            // 지원하지 않는 ACE가 존재하면 최종 해석을 보류
            if (result.HasUnsupportedAce)
            {
                return Fail(
                    result,
                    AclPermissionAnalysisStatus.Unsupported,
                    "지원하지 않는 ACE 형식이 포함되어 있습니다.");
            }

            if (!result.IsAccessRuleCanonical)
            {
                result.Limitations.Add(
                    "비정규 ACL 순서가 발견되어 실제 접근 판정이 필요합니다.");
            }

            if (result.IsEmptyDacl)
            {
                result.Limitations.Add(
                    "빈 DACL이 발견되었습니다. 소유자 및 특권 효과는 별도입니다.");
            }

            result.Status =
                AclPermissionAnalysisStatus.Completed;

            result.Reason =
                objectKind == AclObjectKind.Directory
                    ? "디렉터리의 개별 ACL 권한 근거 분석을 완료했습니다."
                    : "파일의 개별 ACL 권한 근거 분석을 완료했습니다.";

            return result;
        }
        catch (UnauthorizedAccessException ex)
        {
            return Fail(
                result,
                AclPermissionAnalysisStatus.AccessRestricted,
                ex.Message);
        }
        catch (FileNotFoundException ex)
        {
            return Fail(
                result,
                AclPermissionAnalysisStatus.NotFound,
                ex.Message);
        }
        catch (DirectoryNotFoundException ex)
        {
            return Fail(
                result,
                AclPermissionAnalysisStatus.NotFound,
                ex.Message);
        }
        catch (ArgumentException ex)
        {
            return Fail(
                result,
                AclPermissionAnalysisStatus.Invalid,
                ex.Message);
        }
        catch (NotSupportedException ex)
        {
            return Fail(
                result,
                AclPermissionAnalysisStatus.Unsupported,
                ex.Message);
        }
        catch (Exception ex)
        {
            return Fail(
                result,
                AclPermissionAnalysisStatus.Failed,
                ex.Message);
        }
    }

    // 분석 실패 시 개별 권한을 미확인 상태로 처리
    private static AclPermissionResult Fail(
        AclPermissionResult result,
        AclPermissionAnalysisStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        foreach (var permission in result.Permissions)
        {
            permission.Status =
                AclPermissionStatus.Unknown;
        }

        return result;
    }
}
