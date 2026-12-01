namespace MSIRiskAnalyzer;

// CustomAction의 원본 문자열 대신 분석 상태를 전달
public sealed class AiActionInput
{
    public string ActionReference { get; init; } = "";

    public int ActionType { get; init; }

    public RiskStatus LegacyRisk { get; init; }

    public RiskStatus LegacyAclBasedRisk { get; init; }

    public AclStatus LegacyAcl { get; init; }

    public VerificationStatus LegacyVerification
        { get; init; }

    public IntegratedRiskAnalysisStatus AnalysisStatus
        { get; init; }

    public IntegratedRiskStatus Risk { get; init; }

    public IntegratedRiskEvidenceLevel EvidenceLevel
        { get; init; }

    public IntegratedRiskExecutionStatus ExecutionStatus
        { get; init; }

    public string AppliedRuleId { get; init; } = "";

    public bool IsExecutionModeValid { get; init; }

    public bool IsElevatedCandidate { get; init; }

    public int EvidenceCount { get; init; }

    public int RequiredEvidenceCount { get; init; }

    public int UnsatisfiedRequiredEvidenceCount
        { get; init; }

    public int AccessRestrictedEvidenceCount
        { get; init; }

    public int ConflictingEvidenceCount { get; init; }

    public bool AllRequiredConditionsSatisfied
        { get; init; }

    public bool EvidenceTruncated { get; init; }

    public int IncludedEvidenceCount { get; init; }

    public int OmittedEvidenceCount { get; init; }

    public IReadOnlyList<AiEvidenceInput> Evidence
        { get; init; } = Array.Empty<AiEvidenceInput>();
}
