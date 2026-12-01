using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 통합 실행 경로 분석 상태
public enum CustomActionPathStatus
{
    NotAnalyzed,
    NotApplicable,
    Unsupported,
    Invalid,
    Unresolved,
    Partial,
    RuntimeRequired,
    Estimated
}

// 개별 분석 모듈의 상태 및 판단 근거
public sealed class CustomActionPathStageInfo
{
    public string Stage { get; set; } = "";

    public string Status { get; set; } = "NOT ANALYZED";

    public string Reason { get; set; } = "";
}

// CustomAction 단위 통합 경로 분석 결과
public sealed class CustomActionPathInfo
{
    public string ActionName { get; set; } = "";

    public int BaseType { get; set; }

    public CustomActionPathStatus Status { get; set; }
        = CustomActionPathStatus.NotAnalyzed;

    public string StatusText => Status switch
    {
        CustomActionPathStatus.NotAnalyzed => "NOT ANALYZED",
        CustomActionPathStatus.NotApplicable => "NOT APPLICABLE",
        CustomActionPathStatus.Unsupported => "UNSUPPORTED",
        CustomActionPathStatus.Invalid => "INVALID",
        CustomActionPathStatus.Unresolved => "UNRESOLVED",
        CustomActionPathStatus.Partial => "PARTIAL",
        CustomActionPathStatus.RuntimeRequired => "RUNTIME REQUIRED",
        CustomActionPathStatus.Estimated => "ESTIMATED",
        _ => "NOT ANALYZED"
    };

    public string Reason { get; set; } = "";

    // 개별 문자열 해석 결과
    public MsiFormattedStringResult? FormattedTarget
        { get; set; }

    public MsiFormattedStringResult? PropertySource
        { get; set; }

    // 예상 실행 리소스 정보
    public string ExecutionResourceKind { get; set; } = "";

    public string EstimatedExecutionPath { get; set; } = "";

    public string EstimatedWorkingDirectory { get; set; } = "";

    public string ExecutionPathType { get; set; } = "UNKNOWN";

    public bool HasEstimatedExecutionPath =>
        !string.IsNullOrWhiteSpace(EstimatedExecutionPath);

    public bool HasEstimatedWorkingDirectory =>
        !string.IsNullOrWhiteSpace(EstimatedWorkingDirectory);

    public List<CommandLineResourceInfo> ReferencedResources
        { get; set; } = new();

    public bool ContainsSensitiveReference { get; set; }

    // 분석 과정 및 제한 사항
    public List<CustomActionPathStageInfo> Stages
        { get; set; } = new();

    public List<string> Limitations { get; set; } = new();

    // 정적 분석 결과와 실제 실행 증거를 구분
    public bool ActualResourceExistenceVerified { get; set; }

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeExecutionVerified { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;

    // 통합 경로 분석은 위험 판정을 직접 수행하지 않음
    public bool RiskAssessmentPerformed { get; set; }
}
