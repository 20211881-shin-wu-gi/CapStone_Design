namespace MSIRiskAnalyzer;

// 기존 분석 결과에서 추출한 AI 전용 입력 데이터
public sealed class AiAnalysisInput
{
    public string SchemaVersion { get; init; } = "1.1.0";

    public string AnalysisId { get; init; } = "";

    public string RuleSetVersion { get; init; } = "";

    public IntegratedRiskAnalysisStatus AnalysisStatus
        { get; init; }

    public IntegratedRiskStatus Risk { get; init; }

    public IntegratedRiskEvidenceLevel EvidenceLevel
        { get; init; }

    public string AppliedRuleId { get; init; } = "";

    public int InputActionCount { get; init; }

    public int AnalyzedActionCount { get; init; }

    public int SupportedRiskCount { get; init; }

    public int PotentialRiskCount { get; init; }

    public int ReviewRequiredCount { get; init; }

    public int InsufficientEvidenceCount { get; init; }

    public int NoRiskIndicatorsObservedCount { get; init; }

    public int AccessRestrictedActionCount { get; init; }

    public int ConflictingActionCount { get; init; }

    public bool ActionInventoryComplete { get; init; }

    public bool AllActionsAnalyzed { get; init; }

    public bool SourceActionLimitReached { get; init; }

    public bool SourceEvidenceLimitReached { get; init; }

    public bool InputTruncated { get; init; }

    // AI에 전달되는 데이터의 선별 범위
    public string SelectionPolicyVersion { get; init; } = "1.0.0";

    public int IncludedActionCount { get; init; }

    public int OmittedActionCount { get; init; }

    public int IncludedEvidenceCount { get; init; }

    public int OmittedEvidenceCount { get; init; }

    public bool SelectionLimitReached { get; init; }

    // 기존 엔진에서 확정한 검증 상태를 보존
    public bool UnauthorizedPrivilegeEscalationVerified
        { get; init; }

    public bool ExecutionSessionVerified { get; init; }

    public bool EvidenceAuthenticityVerified { get; init; }

    public bool LegacyRiskVerdictChanged { get; init; }

    public bool PackageExecuted { get; init; }

    public IReadOnlyList<AiActionInput> Actions
        { get; init; } = Array.Empty<AiActionInput>();
}
