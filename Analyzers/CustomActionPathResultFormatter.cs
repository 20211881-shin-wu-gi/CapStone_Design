using System;
using System.Text;

namespace MSIRiskAnalyzer;

// CustomAction 통합 경로 분석 결과 출력
public static class CustomActionPathResultFormatter
{
    public static void Append(
        StringBuilder output,
        CustomActionTargetInfo target)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(target);

        output.AppendLine(
            "========== CUSTOM ACTION PATH ANALYSIS ==========");

        output.AppendLine($"Action: {target.ActionName}");
        output.AppendLine($"Base Type: {target.BaseType}");
        output.AppendLine($"Source Kind: {target.SourceKind}");
        output.AppendLine($"Target Kind: {target.TargetKind}");

        output.AppendLine(
            $"Semantic Status: {target.AnalysisStatus}");

        output.AppendLine(
            $"Semantic Reason: {target.AnalysisReason}");

        output.AppendLine(
            $"Formatted Target: {target.IsFormattedTarget}");

        output.AppendLine(
            $"Execution Action: {target.IsExecutionAction}");

        output.AppendLine(
            $"Source Reference Verified: {target.SourceReferenceVerified}");

        output.AppendLine(
            "Note: Source reference verification concerns MSI table relationships only.");

        var result = target.PathAnalysis;

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");

            return;
        }

        bool sensitive = result.ContainsSensitiveReference;

        // Directory Source 참조 분석 결과
        if (target.DirectorySourceReference != null)
        {
            var reference = target.DirectorySourceReference;

            output.AppendLine();
            output.AppendLine("[DIRECTORY SOURCE]");

            output.AppendLine(
                $"Reference Status: {reference.Status}");

            output.AppendLine(
                $"Reference Verified: {reference.ReferenceVerified}");

            output.AppendLine(
                $"Hierarchy Status: {reference.HierarchyStatus}");

            output.AppendLine(
                $"Estimated Working Directory: " +
                DisplayPath(
                    result.EstimatedWorkingDirectory,
                    sensitive));

            output.AppendLine(
                "Runtime Directory Verified: False");
        }

        // File Source 참조 분석 결과
        if (target.FileSourceReference != null)
        {
            output.AppendLine();
            output.AppendLine("[FILE SOURCE]");

            output.AppendLine(
                $"Reference Status: {target.FileSourceReference.Status}");

            output.AppendLine(
                $"Estimated Source File Path: " +
                DisplayPath(
                    target.EstimatedSourceFilePath,
                    sensitive));

            output.AppendLine(
                "Actual File Existence Verified: False");
        }

        // Formatted 문자열 분석 결과
        AppendFormatted(
            output,
            "FORMATTED TARGET",
            result.FormattedTarget);

        AppendFormatted(
            output,
            "PROPERTY SOURCE",
            result.PropertySource);

        // 실행 파일 및 명령줄 분석 결과
        if (target.CommandLineAnalysis != null)
        {
            var command = target.CommandLineAnalysis;

            output.AppendLine();
            output.AppendLine("[COMMAND LINE ANALYSIS]");

            output.AppendLine(
                $"Status: {command.Status}");

            output.AppendLine(
                $"Execution Resource Kind: {command.ExecutionResourceKind}");

            output.AppendLine(
                $"Executable Path Type: {command.ExecutablePathType}");

            output.AppendLine(
                $"Argument Count: {command.ArgumentCount}");

            output.AppendLine(
                "Raw Arguments: NOT DISPLAYED");

            output.AppendLine(
                "Note: Raw command line arguments may contain sensitive values.");
        }

        // 명령줄 인자의 리소스 후보 출력
        output.AppendLine();
        output.AppendLine("[REFERENCED RESOURCE CANDIDATES]");

        output.AppendLine(
            $"Total Candidates: {result.ReferencedResources.Count}");

        foreach (var resource in result.ReferencedResources)
        {
            output.AppendLine(
                $"Argument Index: {resource.ArgumentIndex}");

            output.AppendLine(
                $"Resource Kind: {resource.ResourceKind}");

            output.AppendLine(
                $"Path Type: {resource.PathType}");

            // 인자 원본 값은 민감 정보 보호를 위해 출력하지 않음
            output.AppendLine(
                "Argument Value: NOT DISPLAYED");

            output.AppendLine(
                $"Actual Existence Verified: {resource.ActualExistenceVerified}");

            output.AppendLine(
                $"Runtime Verification Required: {resource.RuntimeVerificationRequired}");

            output.AppendLine(
                new string('-', 40));
        }

        // 통합 경로 분석 상태 출력
        output.AppendLine();
        output.AppendLine("[INTEGRATED PATH ANALYSIS]");

        output.AppendLine($"Status: {result.StatusText}");
        output.AppendLine($"Reason: {result.Reason}");

        output.AppendLine(
            $"Execution Resource Kind: {result.ExecutionResourceKind}");

        output.AppendLine(
            $"Execution Path Type: {result.ExecutionPathType}");

        output.AppendLine(
            $"Estimated Execution Path: " +
            DisplayPath(
                result.EstimatedExecutionPath,
                sensitive));

        output.AppendLine(
            $"Estimated Working Directory: " +
            DisplayPath(
                result.EstimatedWorkingDirectory,
                sensitive));

        output.AppendLine(
            $"Contains Sensitive Reference: {sensitive}");

        output.AppendLine(
            $"Actual Resource Existence Verified: {result.ActualResourceExistenceVerified}");

        output.AppendLine(
            $"Runtime Path Verified: {result.RuntimePathVerified}");

        output.AppendLine(
            $"Runtime Execution Verified: {result.RuntimeExecutionVerified}");

        output.AppendLine(
            $"Runtime Verification Required: {result.RuntimeVerificationRequired}");

        output.AppendLine(
            $"Risk Assessment Performed: {result.RiskAssessmentPerformed}");

        // 개별 분석 단계 상태 출력
        output.AppendLine();
        output.AppendLine("[PATH ANALYSIS STAGES]");

        foreach (var stage in result.Stages)
        {
            output.AppendLine(
                $"{stage.Stage}: {stage.Status}");
        }

        // 분석 제한 사항 출력
        output.AppendLine();
        output.AppendLine("[PATH ANALYSIS LIMITATIONS]");

        foreach (string limitation in result.Limitations)
        {
            output.AppendLine($"- {limitation}");
        }

        output.AppendLine(
            "Note: Estimated paths do not establish actual runtime access.");

        output.AppendLine(
            "Note: Existing ACL and execution verification results are evaluated separately.");

        output.AppendLine();
    }

    // Formatted 참조 상태만 출력하고 치환된 값은 노출하지 않음
    private static void AppendFormatted(
        StringBuilder output,
        string heading,
        MsiFormattedStringResult? formatted)
    {
        if (formatted == null)
        {
            return;
        }

        output.AppendLine();
        output.AppendLine($"[{heading}]");

        output.AppendLine($"Status: {formatted.Status}");

        output.AppendLine(
            $"Total References: {formatted.TotalReferences}");

        output.AppendLine(
            $"Resolved References: {formatted.ResolvedReferences}");

        output.AppendLine(
            $"Unresolved References: {formatted.UnresolvedReferences}");

        output.AppendLine(
            $"Contains Sensitive Reference: {formatted.ContainsSensitiveReference}");

        foreach (var reference in formatted.References)
        {
            output.AppendLine(
                $"Reference Kind: {reference.Kind}");

            output.AppendLine(
                $"Reference Status: {reference.Status}");

            output.AppendLine(
                $"Sensitive Reference: {reference.IsSensitive}");

            output.AppendLine(
                "Resolved Value: NOT DISPLAYED");

            output.AppendLine(
                new string('-', 40));
        }

        output.AppendLine(
            $"Runtime Value Verified: {formatted.RuntimeValueVerified}");
    }

    // 민감 참조 및 미해석 경로의 출력 제한
    private static string DisplayPath(
        string? path,
        bool sensitive)
    {
        if (sensitive)
        {
            return "(redacted)";
        }

        return string.IsNullOrWhiteSpace(path)
            ? "(not resolved)"
            : path;
    }
}
