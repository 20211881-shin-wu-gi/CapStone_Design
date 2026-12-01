using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;

namespace MSIRiskAnalyzer;

// 대상 파일과 상위 디렉터리의 ACL을 독립적으로 분석
public static class AclPathAnalyzer
{
    private const int MaximumDirectoryDepth = 256;

    public static AclPathResult AnalyzeFilePath(string path)
    {
        var result = new AclPathResult
        {
            TargetPath = path ?? ""
        };

        result.Limitations.Add(
            "각 객체의 현재 ACL을 독립적으로 분석합니다.");

        result.Limitations.Add(
            "상위 디렉터리의 허용 권한을 대상 파일의 권한으로 확정하지 않습니다.");

        result.Limitations.Add(
            "상속된 ACE의 정확한 원본 디렉터리는 확정하지 않습니다.");

        result.Limitations.Add(
            "상속 가능 플래그는 미래 하위 객체의 실제 ACL을 보장하지 않습니다.");

        result.Limitations.Add(
            "실제 사용자 토큰의 접근 권한을 확정하지 않습니다.");

        result.Limitations.Add(
            "파일 및 디렉터리의 생성, 변경, 삭제를 수행하지 않습니다.");

        result.Limitations.Add(
            "경로와 ACL 조회 사이의 상태 변경 가능성이 존재합니다.");

        try
        {
            // 대상 파일의 경로 및 ACL 분석
            var target =
                AclPermissionAnalyzer.AnalyzeFile(path);

            result.TargetFileResult = target;
            result.TargetPath = target.TargetPath;

            // 유효하지 않은 경로 및 미지원 경로는
            // 추가 경로 분석 없이 종료
            if (target.Status ==
                AclPermissionAnalysisStatus.Invalid)
            {
                result.Status =
                    AclPathAnalysisStatus.Invalid;

                result.Reason = target.Reason;

                return result;
            }

            if (target.Status ==
                AclPermissionAnalysisStatus.Unsupported)
            {
                result.Status =
                    AclPathAnalysisStatus.Unsupported;

                result.Reason = target.Reason;

                return result;
            }

            // 대상 파일의 ACL 조회가 완료된 경우에만
            // 상위 경로 분석을 수행
            if (target.Status !=
                AclPermissionAnalysisStatus.Completed)
            {
                result.Status =
                    AclPathAnalysisStatus.Partial;

                result.Reason =
                    "대상 파일 ACL 분석이 완료되지 않아 " +
                    "상위 경로 분석을 보류했습니다.";

                return result;
            }

            string fullPath = target.TargetPath;

            string root =
                Path.GetPathRoot(fullPath) ?? "";

            string? current =
                Path.GetDirectoryName(fullPath);

            int depth = 0;

            // 직접 상위 디렉터리부터 드라이브 루트까지 검사
            while (!string.IsNullOrEmpty(current))
            {
                if (depth >= MaximumDirectoryDepth)
                {
                    result.Status =
                        AclPathAnalysisStatus.Partial;

                    result.Reason =
                        "최대 상위 디렉터리 분석 깊이에 도달했습니다.";

                    return result;
                }

                current =
                    Path.TrimEndingDirectorySeparator(current);

                bool isRoot = string.Equals(
                    current,
                    root,
                    StringComparison.OrdinalIgnoreCase);

                var permission =
                    AclPermissionAnalyzer.AnalyzeDirectory(
                        current);

                var entry = new AclDirectoryEntry
                {
                    DirectoryPath = current,
                    Depth = depth,
                    IsDirectParent = depth == 0,
                    IsRoot = isRoot,
                    PermissionResult = permission
                };

                // 개별 디렉터리의 상속 정보 구조화
                AnalyzeInheritance(entry);

                result.Directories.Add(entry);

                if (permission.Status ==
                    AclPermissionAnalysisStatus.Completed)
                {
                    result.CompletedDirectoryCount++;
                }
                else
                {
                    result.IncompleteDirectoryCount++;
                }

                // 미지원 경로를 발견하면 추가 탐색 중단
                if (permission.Status ==
                    AclPermissionAnalysisStatus.Unsupported)
                {
                    result.Status =
                        AclPathAnalysisStatus.Partial;

                    result.Reason =
                        "상위 경로에서 미지원 분석 대상이 발견되었습니다.";

                    return result;
                }

                if (isRoot)
                {
                    result.RootReached = true;
                    break;
                }

                string? next =
                    Path.GetDirectoryName(current);

                // 경로 반복 및 비정상 계층 방지
                if (string.Equals(
                    current,
                    next,
                    StringComparison.OrdinalIgnoreCase))
                {
                    result.Status =
                        AclPathAnalysisStatus.Partial;

                    result.Reason =
                        "상위 경로가 반복되어 분석을 중단했습니다.";

                    return result;
                }

                current = next;
                depth++;
            }

            if (!result.RootReached ||
                result.IncompleteDirectoryCount > 0)
            {
                result.Status =
                    AclPathAnalysisStatus.Partial;

                result.Reason =
                    "일부 상위 디렉터리의 ACL 분석이 완료되지 않았습니다.";
            }
            else
            {
                result.Status =
                    AclPathAnalysisStatus.Completed;

                result.Reason =
                    "대상 파일 및 전체 상위 디렉터리의 " +
                    "ACL 근거 분석을 완료했습니다.";
            }

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                AclPathAnalysisStatus.Failed;

            result.Reason = ex.Message;

            return result;
        }
    }

    // 현재 객체에 기록된 상속 관련 ACE 정보 집계
    private static void AnalyzeInheritance(
        AclDirectoryEntry entry)
    {
        var permission = entry.PermissionResult;

        if (permission.Status !=
            AclPermissionAnalysisStatus.Completed)
        {
            return;
        }

        entry.InheritanceInformationAvailable = true;

        entry.IsInheritanceProtected =
            permission.IsAccessRuleProtected;

        var rules = permission.Rules;

        entry.ExplicitRuleCount =
            rules.Count(x => !x.IsInherited);

        entry.InheritedRuleCount =
            rules.Count(x => x.IsInherited);

        entry.ApplicableRuleCount =
            rules.Count(x => x.AppliesToCurrentObject);

        entry.InheritOnlyRuleCount =
            rules.Count(x =>
                (x.PropagationFlags &
                 PropagationFlags.InheritOnly) != 0);

        entry.ObjectInheritRuleCount =
            rules.Count(x =>
                (x.InheritanceFlags &
                 InheritanceFlags.ObjectInherit) != 0);

        entry.ContainerInheritRuleCount =
            rules.Count(x =>
                (x.InheritanceFlags &
                 InheritanceFlags.ContainerInherit) != 0);

        entry.NoPropagateInheritRuleCount =
            rules.Count(x =>
                (x.PropagationFlags &
                 PropagationFlags.NoPropagateInherit) != 0);
    }
}
