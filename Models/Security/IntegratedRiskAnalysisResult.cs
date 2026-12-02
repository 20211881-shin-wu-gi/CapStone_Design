namespace MSIRiskAnalyzer;

// 하나의 MSI에 대한 전체 통합 위험 분석 결과
public sealed class IntegratedRiskAnalysisResult
{
    public string AnalysisId { get; init; }
        = Guid.NewGuid().ToString("N");

    public string RuleSetVersion { get; init; } = "1.0.0";

    // 분석 대상 MSI 정보
    public string MsiPath { get; init; } = "";

    public string ProductName { get; init; } = "";

    public string ProductVersion { get; init; } = "";

    public string ProductCode { get; init; } = "";

    // 분석 시각
    public DateTimeOffset? AnalysisStartedUtc
        { get; internal set; }

    public DateTimeOffset? AnalysisCompletedUtc
        { get; internal set; }

    // 전체 통합 위험 및 분석 상태
    public IntegratedRiskAnalysisStatus Status
        { get; internal set; }
        = IntegratedRiskAnalysisStatus.NotAnalyzed;

    public IntegratedRiskStatus Risk
        { get; internal set; }
        = IntegratedRiskStatus.NotAnalyzed;

    public IntegratedRiskEvidenceLevel EvidenceLevel
        { get; internal set; }
        = IntegratedRiskEvidenceLevel.NotEvaluated;

    public string Reason { get; internal set; } = "";

    public string AppliedRuleId { get; internal set; } = "";

    // 입력 범위와 분석 누락 여부
    public int InputActionCount { get; internal set; }

    public int InvalidInputCount { get; internal set; }

    public int DuplicateInputCount { get; internal set; }

    public bool ActionLimitReached { get; internal set; }

    public bool EvidenceLimitReached { get; internal set; }
    public bool ComparisonLimitReached { get; internal set; }

    public bool ActionInventoryComplete { get; internal set; }

    // 개별 CustomAction 분석 결과
    public List<IntegratedRiskActionResult> Actions
        { get; } = new();

    public List<string> Limitations { get; } = new();

    public List<string> RecommendedChecks { get; } = new();

    public int ActionCount => Actions.Count;

    public int CompletedActionCount =>
        Actions.Count(x =>
            x.AnalysisStatus == IntegratedRiskAnalysisStatus.Completed);

    // 정적 분석이 완료된 Action 수
    public int StaticAnalysisCompletedActionCount =>
        Actions.Count(x => x.StaticAnalysisCompleted);

    public int PartialActionCount =>
        Actions.Count(x =>
            x.AnalysisStatus == IntegratedRiskAnalysisStatus.Partial);

    public int SupportedRiskCount =>
        Actions.Count(x =>
            x.Risk == IntegratedRiskStatus.SupportedRisk);

    public int PotentialRiskCount =>
        Actions.Count(x =>
            x.Risk == IntegratedRiskStatus.PotentialRisk);

    public int ReviewRequiredCount =>
        Actions.Count(x =>
            x.Risk == IntegratedRiskStatus.ReviewRequired);

    public int InsufficientEvidenceCount =>
        Actions.Count(x =>
            x.Risk == IntegratedRiskStatus.InsufficientEvidence);

    public int NoRiskIndicatorsObservedCount =>
        Actions.Count(x =>
            x.Risk == IntegratedRiskStatus.NoRiskIndicatorsObserved);

    public int NotAnalyzedCount =>
        Actions.Count(x =>
            x.Risk == IntegratedRiskStatus.NotAnalyzed);

    public int AccessRestrictedActionCount =>
        Actions.Count(x =>
            x.AnalysisStatus == IntegratedRiskAnalysisStatus.AccessRestricted ||
            x.AccessRestrictedEvidenceCount > 0);

    public int ConflictingActionCount =>
        Actions.Count(x =>
            x.ConflictingEvidenceCount > 0 ||
            x.EvidenceLevel == IntegratedRiskEvidenceLevel.Conflicting);

    public int EvidenceCount =>
        Actions.Sum(x => x.EvidenceCount);

    // 빈 목록이나 누락된 입력을 분석 완료로 간주하지 않음
    public bool AllActionsAnalyzed =>
        Status == IntegratedRiskAnalysisStatus.Completed &&
        ActionInventoryComplete &&
        InputActionCount > 0 &&
        ActionCount == InputActionCount &&
        CompletedActionCount == ActionCount &&
        InvalidInputCount == 0 &&
        DuplicateInputCount == 0 &&
        !ActionLimitReached &&
        !EvidenceLimitReached &&
        !ComparisonLimitReached;

    // 통합 위험 판정은 취약점 악용 성공의 확정 증거가 아님
    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool ExecutionSessionVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool LegacyRiskVerdictChanged => false;

    public bool FileContentModified => false;

    public bool PackageExecuted => false;
}
