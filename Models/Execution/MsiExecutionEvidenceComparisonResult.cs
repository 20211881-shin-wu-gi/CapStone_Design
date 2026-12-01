namespace MSIRiskAnalyzer;

// 개별 증거 비교 상태
public enum MsiExecutionEvidenceComparisonStatus
{
    NotCompared,
    Match,
    DifferenceObserved,
    InsufficientEvidence,
    AccessRestricted,
    InvalidInput
}

// 전체 증거 비교 상태
public enum MsiExecutionEvidenceComparisonSummary
{
    NotCompared,
    ObservationsMatched,
    DifferencesObserved,
    Partial,
    InsufficientEvidence,
    InvalidInput
}

// 개별 증거 비교 결과
public sealed class MsiExecutionEvidenceCheck
{
    public string Name
        { get; internal set; } = "";

    public string InstallValue
        { get; internal set; } = "";

    public string RepairValue
        { get; internal set; } = "";

    public MsiExecutionEvidenceComparisonStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";
}

// 작업 이름 집합 비교 결과
public sealed class MsiExecutionActionComparison
{
    public string Category
        { get; internal set; } = "";

    public MsiExecutionEvidenceComparisonStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public List<string> CommonObservations
        { get; } = new();

    public List<string> InstallOnlyObservations
        { get; } = new();

    public List<string> RepairOnlyObservations
        { get; } = new();

    public int CommonCount =>
        CommonObservations.Count;

    public int InstallOnlyCount =>
        InstallOnlyObservations.Count;

    public int RepairOnlyCount =>
        RepairOnlyObservations.Count;

    // 로그 미관측은 실제 미실행을 의미하지 않음
    public bool ActualExecutionDifferenceVerified =>
        false;
}

// 설치 및 복구 로그 증거 통합 비교 결과
public sealed class MsiExecutionEvidenceComparisonResult
{
    public Guid ComparisonId
        { get; } = Guid.NewGuid();

    public DateTimeOffset ComparedUtc
        { get; } = DateTimeOffset.UtcNow;

    public Guid? InstallSessionId
        { get; internal set; }

    public Guid? RepairSessionId
        { get; internal set; }

    public MsiExecutionEvidenceComparisonSummary Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public List<MsiExecutionEvidenceCheck> Checks
        { get; } = new();

    public List<MsiExecutionActionComparison> ActionComparisons
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    public List<string> Warnings
        { get; } = new();

    public int ComparisonCount =>
        Checks.Count + ActionComparisons.Count;

    public int MatchCount =>
        CountStatus(
            MsiExecutionEvidenceComparisonStatus.Match);

    public int DifferenceCount =>
        CountStatus(
            MsiExecutionEvidenceComparisonStatus
                .DifferenceObserved);

    public int UnavailableCount =>
        ComparisonCount -
        MatchCount -
        DifferenceCount;

    public bool DifferencesDetected =>
        DifferenceCount > 0;

    public bool AllComparedObservationsMatched =>
        ComparisonCount > 0 &&
        MatchCount == ComparisonCount;

    private int CountStatus(
        MsiExecutionEvidenceComparisonStatus status)
    {
        return Checks.Count(x => x.Status == status) +
               ActionComparisons.Count(
                   x => x.Status == status);
    }

    // 비교 결과만으로 실행 세션과 취약점을 확정하지 않음
    public bool PackageIdentityVerified => false;

    public bool ExecutionSessionsVerified => false;

    public bool ActualExecutionDifferenceVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
