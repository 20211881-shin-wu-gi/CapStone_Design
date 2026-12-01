using System;
using System.IO;
using System.Linq;
using System.Security.Principal;

namespace MSIRiskAnalyzer;

// 현재 사용자 컨텍스트의 비파괴 접근 분석
public static class DetailedEffectiveAccessAnalyzer
{
    private static readonly AclPermissionKind[] FilePermissions =
    {
        AclPermissionKind.ReadData,
        AclPermissionKind.WriteData,
        AclPermissionKind.AppendData,
        AclPermissionKind.ExecuteFile,
        AclPermissionKind.WriteAttributes,
        AclPermissionKind.WriteExtendedAttributes,
        AclPermissionKind.Delete,
        AclPermissionKind.ChangePermissions,
        AclPermissionKind.TakeOwnership,
        AclPermissionKind.ReadPermissions
    };

    private static readonly AclPermissionKind[] DirectoryPermissions =
    {
        AclPermissionKind.ListDirectory,
        AclPermissionKind.CreateFiles,
        AclPermissionKind.CreateDirectories,
        AclPermissionKind.Traverse,
        AclPermissionKind.DeleteSubdirectoriesAndFiles,
        AclPermissionKind.WriteAttributes,
        AclPermissionKind.WriteExtendedAttributes,
        AclPermissionKind.Delete,
        AclPermissionKind.ChangePermissions,
        AclPermissionKind.TakeOwnership,
        AclPermissionKind.ReadPermissions
    };

    // 파일 접근 분석 진입점
    public static DetailedEffectiveAccessResult AnalyzeFile(
        string path)
    {
        return Analyze(path, AclObjectKind.File);
    }

    // 디렉터리 접근 분석 진입점
    public static DetailedEffectiveAccessResult AnalyzeDirectory(
        string path)
    {
        return Analyze(path, AclObjectKind.Directory);
    }

    // 공통 접근 분석 처리
    private static DetailedEffectiveAccessResult Analyze(
        string path,
        AclObjectKind objectKind)
    {
        var result = new DetailedEffectiveAccessResult
        {
            TargetPath = path ?? "",
            ObjectKind = objectKind
        };

        InitializePermissions(result);
        InitializeLimitations(result);

        try
        {
            // 입력 경로 및 대상 객체 유형 확인
            if (!ValidateTarget(result))
                return result;

            // 기존 보안 토큰 분석기 재사용
            result.TokenResult =
                WindowsTokenAnalyzer.AnalyzeCurrent();

            result.GroupResult =
                WindowsTokenGroupAnalyzer.AnalyzeCurrent();

            var token = result.TokenResult;
            var groups = result.GroupResult;

            // 불완전한 보안 컨텍스트에서 검사하지 않음
            if (token.Status !=
                    WindowsTokenAnalysisStatus.Completed ||
                groups.Status !=
                    WindowsTokenGroupAnalysisStatus.Completed ||
                !token.IdentityVerified ||
                !groups.IdentityVerified ||
                !groups.TokenGroupMembershipVerified ||
                !string.Equals(
                    token.UserSid,
                    groups.UserSid,
                    StringComparison.OrdinalIgnoreCase))
            {
                result.Status =
                    DetailedEffectiveAccessStatus.ContextUnverified;

                result.Reason =
                    "현재 보안 컨텍스트를 충분히 확인하지 못했습니다.";

                return result;
            }

            result.ContextVerified = true;

            result.StandardUserCandidate =
                token.IsStandardUserCandidate;

            // 관리자, SYSTEM, 제한 관리자 및 가장 컨텍스트 제외
            if (!result.StandardUserCandidate)
            {
                result.Status =
                    DetailedEffectiveAccessStatus.StandardUserRequired;

                result.Reason =
                    $"일반 사용자 검증 후보가 아닙니다: " +
                    $"{token.ContextKind}";

                return result;
            }

            // 현재 사용자 SID 재확인
            using WindowsIdentity identity =
                WindowsIdentity.GetCurrent();

            if (!string.Equals(
                identity.User?.Value,
                token.UserSid,
                StringComparison.OrdinalIgnoreCase))
            {
                result.ContextVerified = false;

                result.Status =
                    DetailedEffectiveAccessStatus.ContextUnverified;

                result.Reason =
                    "접근 검사 직전 사용자 SID가 일치하지 않습니다.";

                return result;
            }

            // 파일과 디렉터리의 접근 검사 분리
            if (objectKind == AclObjectKind.File)
                AnalyzeFileAccess(result);
            else
                AnalyzeDirectoryAccess(result);

            // 모든 권한을 확인하지 못한 경우 부분 분석 유지
            result.Status = result.AllPermissionsVerified
                ? DetailedEffectiveAccessStatus.Completed
                : DetailedEffectiveAccessStatus.Partial;

            result.Reason =
                "지원되는 비파괴 접근 검사를 수행했습니다. " +
                "미수행 권한은 NotTested 상태로 유지합니다.";

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                DetailedEffectiveAccessStatus.Failed;

            result.Reason = ex.Message;
            result.Errors.Add(ex.Message);

            return result;
        }
    }

    // 객체 유형에 맞는 권한 항목 초기화
    private static void InitializePermissions(
        DetailedEffectiveAccessResult result)
    {
        var permissions =
            result.ObjectKind == AclObjectKind.File
                ? FilePermissions
                : DirectoryPermissions;

        foreach (var permission in permissions)
        {
            result.Permissions.Add(
                new DetailedAccessPermissionResult
                {
                    Permission = permission,
                    Reason = "해당 권한의 실제 접근 검사를 수행하지 않았습니다."
                });
        }
    }

    // 분석 결과 해석에 필요한 제한 사항 기록
    private static void InitializeLimitations(
        DetailedEffectiveAccessResult result)
    {
        result.Limitations.Add(
            "현재 실행 컨텍스트에서만 접근을 검사합니다.");

        result.Limitations.Add(
            "일반 사용자 후보는 실제 계정 유형의 확정이 아닙니다.");

        result.Limitations.Add(
            "토큰 및 그룹 조회 결과가 동일한 SID를 가지더라도 " +
            "동일한 토큰 객체임을 확정하지 않습니다.");

        result.Limitations.Add(
            "파일 열기 결과는 요청한 복합 접근 권한의 결과입니다.");

        result.Limitations.Add(
            "파일 열기 성공은 실제 내용 변경 성공을 의미하지 않습니다.");

        result.Limitations.Add(
            "디렉터리 목록 조회는 생성 및 삭제 권한을 확정하지 않습니다.");

        result.Limitations.Add(
            "파일 생성, 삭제, 교체, ACL 및 소유권 변경을 수행하지 않습니다.");

        result.Limitations.Add(
            "검사 시점 사이에 대상 경로와 보안 상태가 변경될 수 있습니다.");

        result.Limitations.Add(
            "정적 ACL 근거와 실제 접근 결과는 별도로 관리합니다.");
    }

    // 로컬 고정 드라이브 및 재분석 지점 확인
    private static bool ValidateTarget(
        DetailedEffectiveAccessResult result)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(result.TargetPath) ||
                !Path.IsPathFullyQualified(result.TargetPath))
            {
                result.Status =
                    DetailedEffectiveAccessStatus.Invalid;

                result.Reason =
                    "완전한 절대 경로가 필요합니다.";

                return false;
            }

            string fullPath =
                Path.GetFullPath(result.TargetPath);

            result.TargetPath = fullPath;

            if (fullPath.Length < 3 ||
                !char.IsAsciiLetter(fullPath[0]) ||
                fullPath[1] != ':' ||
                fullPath[2] != '\\' ||
                fullPath.IndexOf(':', 2) >= 0)
            {
                result.Status =
                    DetailedEffectiveAccessStatus.Unsupported;

                result.Reason =
                    "일반적인 로컬 드라이브 경로만 지원합니다.";

                return false;
            }

            string root = Path.GetPathRoot(fullPath)!;

            if (new DriveInfo(root).DriveType != DriveType.Fixed)
            {
                result.Status =
                    DetailedEffectiveAccessStatus.Unsupported;

                result.Reason =
                    "로컬 고정 드라이브만 지원합니다.";

                return false;
            }

            string? current = fullPath;
            bool first = true;

            while (!string.IsNullOrEmpty(current))
            {
                FileAttributes attributes =
                    File.GetAttributes(current);

                // 심볼릭 링크 및 정션 등의 대상 제외
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    result.Status =
                        DetailedEffectiveAccessStatus.Unsupported;

                    result.Reason =
                        "재분석 지점이 포함된 경로는 지원하지 않습니다.";

                    return false;
                }

                if (first)
                {
                    bool isDirectory =
                        (attributes & FileAttributes.Directory) != 0;

                    if (isDirectory !=
                        (result.ObjectKind == AclObjectKind.Directory))
                    {
                        result.Status =
                            DetailedEffectiveAccessStatus.Invalid;

                        result.Reason =
                            "요청한 객체 유형과 실제 대상이 다릅니다.";

                        return false;
                    }

                    first = false;
                }

                current = Path.GetDirectoryName(current);
            }

            result.TargetValidated = true;

            return true;
        }
        catch (FileNotFoundException ex)
        {
            result.Status =
                DetailedEffectiveAccessStatus.NotFound;

            result.Reason = ex.Message;

            return false;
        }
        catch (DirectoryNotFoundException ex)
        {
            result.Status =
                DetailedEffectiveAccessStatus.NotFound;

            result.Reason = ex.Message;

            return false;
        }
        catch (ArgumentException ex)
        {
            result.Status =
                DetailedEffectiveAccessStatus.Invalid;

            result.Reason = ex.Message;

            return false;
        }
        catch (Exception ex)
        {
            result.Status =
                DetailedEffectiveAccessStatus.Failed;

            result.Reason = ex.Message;
            result.Errors.Add(ex.Message);

            return false;
        }
    }

    // 기존 비파괴 파일 접근 분석기 재사용
    private static void AnalyzeFileAccess(
        DetailedEffectiveAccessResult result)
    {
        EffectiveAccessResult legacy =
            EffectiveAccessAnalyzer.AnalyzeStructured(
                result.TargetPath);

        if (legacy.IsAdministrator ||
            legacy.IsSystem ||
            !string.Equals(
                legacy.UserSid,
                result.TokenResult?.UserSid,
                StringComparison.OrdinalIgnoreCase))
        {
            result.ContextVerified = false;

            result.Errors.Add(
                "기존 접근 검사기의 사용자 컨텍스트가 일치하지 않습니다.");

            return;
        }

        // 복합 파일 열기 결과를 별도의 근거로 보존
        RecordFileOpenResult(
            result,
            AclPermissionKind.ReadData,
            legacy.ReadAccess);

        RecordFileOpenResult(
            result,
            AclPermissionKind.WriteData,
            legacy.WriteAccess);
    }

    // 파일 열기 결과 기록
    private static void RecordFileOpenResult(
        DetailedEffectiveAccessResult result,
        AclPermissionKind permission,
        FileAccessStatus status)
    {
        var item = result.Permissions.Single(
            x => x.Permission == permission);

        item.Status = status;

        item.EvidenceKind =
            DetailedAccessEvidenceKind.FileOpen;

        item.AccessAttempted =
            status != FileAccessStatus.NotTested;

        // 복합 접근 요청 성공은 허용 근거로 사용
        // 거부 결과는 개별 권한 비트의 거부를 확정하지 않음
        item.AccessVerified =
            status == FileAccessStatus.Allowed;

        item.Reason = status switch
        {
            FileAccessStatus.Allowed =>
                "복합 파일 열기 요청에 성공했습니다.",

            FileAccessStatus.Denied =>
                "복합 파일 열기 요청이 거부되었습니다. " +
                "개별 권한 비트의 거부는 확정하지 않습니다.",

            FileAccessStatus.Unknown =>
                "파일 열기 요청의 결과를 확인하지 못했습니다.",

            _ => "파일 열기 검사를 수행하지 않았습니다."
        };
    }

    // 디렉터리 목록 조회 검사
    private static void AnalyzeDirectoryAccess(
        DetailedEffectiveAccessResult result)
    {
        var item = result.Permissions.Single(
            x => x.Permission ==
                AclPermissionKind.ListDirectory);

        item.AccessAttempted = true;

        item.EvidenceKind =
            DetailedAccessEvidenceKind.DirectoryEnumeration;

        try
        {
            // 재귀 탐색 없이 목록 조회 가능 여부만 확인
            using var enumerator =
                Directory.EnumerateFileSystemEntries(
                    result.TargetPath).GetEnumerator();

            // 빈 디렉터리도 정상 조회로 처리
            _ = enumerator.MoveNext();

            item.Status = FileAccessStatus.Allowed;
            item.AccessVerified = true;

            item.Reason =
                "디렉터리 목록 조회 요청에 성공했습니다.";
        }
        catch (UnauthorizedAccessException)
        {
            item.Status = FileAccessStatus.Denied;

            item.Reason =
                "디렉터리 목록 조회 요청이 거부되었습니다.";
        }
        catch (Exception ex)
        {
            item.Status = FileAccessStatus.Unknown;
            item.Reason = ex.Message;

            result.Errors.Add(ex.Message);
        }
    }
}
