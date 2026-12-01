namespace MSIRiskAnalyzer;

// 개별 증거 비교 항목
public enum DynamicCorrelationKind
{
    Timestamp,
    MsiPath,
    ProductCode,
    ActionName,
    TargetPath,
    ExecutionUser,
    ProcessGuid,
    ParentProcessGuid,
    ComputerName
}

// 개별 비교 결과
public enum DynamicCorrelationStatus
{
    NotCompared,
    Match,
    Mismatch,
    InsufficientEvidence,
    AccessRestricted,
    InvalidEvidence
}

// 종합 분석 상태
public enum DynamicEvidenceAnalysisStatus
{
    NotAnalyzed,
    ConsistentIndicators,
    ConflictingIndicators,
    InsufficientEvidence,
    AccessRestricted,
    Invalid
}

// 두 증거 사이의 개별 비교 결과
public sealed class DynamicCorrelationCheck
{
    public DynamicCorrelationKind Kind { get; init; }

    public DynamicCorrelationStatus Status { get; init; }

    public string Reason { get; init; } = "";
}

// 상관관계 분석 결과
public sealed class DynamicEvidenceCorrelationResult
{
    public string FirstEvidenceId { get; init; } = "";

    public string SecondEvidenceId { get; init; } = "";

    public DynamicEvidenceAnalysisStatus Status
    {
        get;
        internal set;
    }

    public string Reason { get; internal set; } = "";

    public List<DynamicCorrelationCheck> Checks { get; } = new();

    public List<string> Limitations { get; } = new();

    public int MatchCount =>
        Checks.Count(x =>
            x.Status == DynamicCorrelationStatus.Match);

    public int MismatchCount =>
        Checks.Count(x =>
            x.Status == DynamicCorrelationStatus.Mismatch);

    public int InsufficientEvidenceCount =>
        Checks.Count(x =>
            x.Status ==
                DynamicCorrelationStatus.InsufficientEvidence);

    public int InvalidEvidenceCount =>
        Checks.Count(x =>
            x.Status ==
                DynamicCorrelationStatus.InvalidEvidence);

    // 상관관계 비교만으로 실제 실행을 확정하지 않음
    public bool RuntimeExecutionVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool RiskVerdictChanged => false;
}
