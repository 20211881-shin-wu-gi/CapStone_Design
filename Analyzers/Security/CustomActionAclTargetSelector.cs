using System;
using System.IO;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// ACL 분석 대상의 역할
public enum CustomActionAclTargetRole
{
    ExecutionFile,
    SourceFile,
    WorkingDirectory,
    ReferencedResource
}

// ACL 분석 대상 적합성 상태
public enum CustomActionAclTargetStatus
{
    Candidate,
    RuntimeRequired,
    Unsupported,
    Invalid,
    SensitiveRestricted
}

// 개별 ACL 분석 대상 후보
public sealed class CustomActionAclTargetCandidate
{
    public string ActionName { get; set; } = "";

    public CustomActionAclTargetRole Role { get; set; }

    public string Path { get; set; } = "";

    public AclObjectKind? ExpectedObjectKind { get; set; }

    public CustomActionAclTargetStatus Status { get; set; }

    public string Reason { get; set; } = "";

    // 정적 후보와 실제 실행 증거를 구분
    public bool RuntimeVerificationRequired { get; set; } = true;

    public bool ActualExistenceVerified { get; set; }

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeExecutionVerified { get; set; }

    public bool AclAnalysisPerformed { get; set; }
}

// CustomAction ACL 분석 대상 선정기
public static class CustomActionAclTargetSelector
{
    public static List<CustomActionAclTargetCandidate> Select(
        CustomActionTargetInfo? target)
    {
        var results =
            new List<CustomActionAclTargetCandidate>();

        if (target == null ||
            target.PathAnalysis == null ||
            !target.IsExecutionAction)
        {
            return results;
        }

        var pathInfo = target.PathAnalysis;

        // 민감한 참조가 포함된 경우 경로 노출 방지
        if (pathInfo.ContainsSensitiveReference ||
            target.CommandLineAnalysis?.ContainsSensitiveReference == true)
        {
            results.Add(new CustomActionAclTargetCandidate
            {
                ActionName = target.ActionName,
                Status = CustomActionAclTargetStatus.SensitiveRestricted,
                Reason = "민감한 참조가 포함되어 분석을 제한합니다."
            });

            return results;
        }

        // 기본 분석 상태가 유효한 경우만 후보를 선정
        if (target.AnalysisStatus !=
            CustomActionTargetAnalysisStatus.Analyzed)
        {
            return results;
        }

        // Stage17_6_2_FileDllSource
        // Type 17 DLL은 File 테이블 기반 경로를 독립적으로 평가
        bool isFileBasedDll =
            target.BaseType == 17 &&
            !string.IsNullOrWhiteSpace(
                target.EstimatedSourceFilePath);

        bool pathAnalysisUsable =
            pathInfo.Status != CustomActionPathStatus.Invalid &&
            pathInfo.Status != CustomActionPathStatus.Unsupported &&
            pathInfo.Status != CustomActionPathStatus.NotApplicable &&
            pathInfo.Status != CustomActionPathStatus.NotAnalyzed;

        if (!pathAnalysisUsable && !isFileBasedDll)
        {
            return results;
        }

        // 유효한 통합 경로가 있는 경우 예상 실행 파일 분석
        if (pathAnalysisUsable)
        {
            AddCandidate(
                results,
                target.ActionName,
                pathInfo.EstimatedExecutionPath,
                CustomActionAclTargetRole.ExecutionFile,
                AclObjectKind.File);
        }

        // File 테이블 기반 실행 리소스
        AddCandidate(
            results,
            target.ActionName,
            target.EstimatedSourceFilePath,
            CustomActionAclTargetRole.SourceFile,
            AclObjectKind.File);

        if (pathAnalysisUsable)
        {
            AddCandidate(
                results,
                target.ActionName,
                pathInfo.EstimatedWorkingDirectory,
                CustomActionAclTargetRole.WorkingDirectory,
                AclObjectKind.Directory);

            // 명령줄 참조 경로는 객체 유형을 확정하지 않음
            foreach (var resource in pathInfo.ReferencedResources)
            {
                AddCandidate(
                    results,
                    target.ActionName,
                    resource.OriginalValue,
                    CustomActionAclTargetRole.ReferencedResource,
                    null);
            }
        }

        return results;
    }

    private static void AddCandidate(
        List<CustomActionAclTargetCandidate> results,
        string actionName,
        string? path,
        CustomActionAclTargetRole role,
        AclObjectKind? objectKind)
    {
        // 경로가 제공되지 않은 경우 후보를 생성하지 않음
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var candidate = Evaluate(
            actionName,
            path,
            role,
            objectKind);

        // 동일 역할 및 경로의 중복 기록 방지
        foreach (var existing in results)
        {
            if (existing.Role == candidate.Role &&
                string.Equals(
                    existing.Path,
                    candidate.Path,
                    StringComparison.Ordinal))
            {
                return;
            }
        }

        results.Add(candidate);
    }

    // 파일 시스템에 접근하지 않고 경로 형식만 검사
    public static CustomActionAclTargetCandidate Evaluate(
        string actionName,
        string? path,
        CustomActionAclTargetRole role,
        AclObjectKind? objectKind)
    {
        var result = new CustomActionAclTargetCandidate
        {
            ActionName = actionName,
            Path = path ?? "",
            Role = role,
            ExpectedObjectKind = objectKind,
            Status = CustomActionAclTargetStatus.Invalid
        };

        if (string.IsNullOrWhiteSpace(path))
        {
            result.Reason = "경로가 비어 있습니다.";
            return result;
        }

        // 제어 문자 및 지원하지 않는 경로 표현식 검사
        if (path.IndexOfAny(
                new[] { '*', '?', '"', '<', '>', '|', '\0' }) >= 0 ||
            path.Any(char.IsControl))
        {
            result.Reason = "유효하지 않은 경로 문자가 존재합니다.";
            return result;
        }

        // 미해석 문자열은 임의로 확장하지 않음
        if (path.Contains('[') ||
            path.Contains(']') ||
            path.Contains('%'))
        {
            result.Status =
                CustomActionAclTargetStatus.RuntimeRequired;

            result.Reason =
                "실행 시점의 문자열 해석이 필요합니다.";

            return result;
        }

        // 네트워크 및 장치 경로 제외
        if (path.StartsWith(@"\\", StringComparison.Ordinal) ||
            path.StartsWith("//", StringComparison.Ordinal))
        {
            result.Status =
                CustomActionAclTargetStatus.Unsupported;

            result.Reason =
                "네트워크 및 장치 경로는 지원하지 않습니다.";

            return result;
        }

        try
        {
            if (!Path.IsPathFullyQualified(path))
            {
                result.Status =
                    CustomActionAclTargetStatus.RuntimeRequired;

                result.Reason =
                    "절대 경로가 아니므로 실행 환경 확인이 필요합니다.";

                return result;
            }

            // 일반적인 Windows 드라이브 절대 경로만 허용
            if (path.Length < 3 ||
                !char.IsAsciiLetter(path[0]) ||
                path[1] != ':' ||
                path[2] != '\\')
            {
                result.Status =
                    CustomActionAclTargetStatus.Unsupported;

                result.Reason =
                    "지원하는 Windows 절대 경로 형식이 아닙니다.";

                return result;
            }

            // 대체 데이터 스트림 및 비표준 구분자 제외
            if (path.IndexOf(':', 2) >= 0 ||
                path.Contains('/'))
            {
                result.Status =
                    CustomActionAclTargetStatus.Unsupported;

                result.Reason =
                    "대체 데이터 스트림 또는 비표준 경로입니다.";

                return result;
            }

            // 경로 정규화 과정에서 의미가 달라지는 후보 제외
            foreach (string segment in path.Substring(3).Split('\\'))
            {
                if (segment == "." ||
                    segment == ".." ||
                    segment.EndsWith('.') ||
                    segment.EndsWith(' '))
                {
                    result.Reason =
                        "모호한 경로 구성 요소가 존재합니다.";

                    return result;
                }
            }

            string normalized = Path.GetFullPath(path);

            result.Path = normalized;

            result.Status =
                CustomActionAclTargetStatus.Candidate;

            result.Reason =
                "경로 형식 검사를 통과한 정적 ACL 분석 후보입니다.";

            return result;
        }
        catch (ArgumentException)
        {
            result.Reason = "경로 형식이 유효하지 않습니다.";
            return result;
        }
        catch (NotSupportedException)
        {
            result.Status =
                CustomActionAclTargetStatus.Unsupported;

            result.Reason = "지원하지 않는 경로 형식입니다.";

            return result;
        }
        catch (PathTooLongException)
        {
            result.Reason = "경로 길이가 허용 범위를 초과합니다.";
            return result;
        }
    }
}
