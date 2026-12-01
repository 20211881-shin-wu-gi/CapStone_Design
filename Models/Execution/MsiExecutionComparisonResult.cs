namespace MSIRiskAnalyzer;

// 통합 설치 및 복구 비교 분석 상태
public enum MsiExecutionComparisonStatus
{
    NotAnalyzed,
    ObservationsMatched,
    DifferencesObserved,
    Partial,
    InsufficientEvidence,
    AccessRestricted,
    InvalidInput,
    PackageChanged,
    Failed
}

// 통합 비교 분석 결과
public sealed class MsiExecutionComparisonResult
{
    public Guid AnalysisId
        { get; } = Guid.NewGuid();

    public DateTimeOffset StartedUtc
        { get; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? CompletedUtc
        { get; internal set; }

    public MsiExecutionComparisonStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public string MsiPath
        { get; internal set; } = "";

    public EvidenceFileHashResult? InitialPackageHash
        { get; internal set; }

    public EvidenceFileHashResult? FinalPackageHash
        { get; internal set; }

    public MsiExecutionLogResult? InstallLog
        { get; internal set; }

    public MsiExecutionLogResult? RepairLog
        { get; internal set; }

    public MsiExecutionEvidenceComparisonResult?
        EvidenceComparison
        { get; internal set; }

    public List<string> Warnings
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    public bool PackageHashesMatched =>
        InitialPackageHash?.HashCollected == true &&
        FinalPackageHash?.HashCollected == true &&
        string.Equals(
            InitialPackageHash.Sha256,
            FinalPackageHash.Sha256,
            StringComparison.OrdinalIgnoreCase);

    public bool PackageContentChanged =>
        InitialPackageHash?.HashCollected == true &&
        FinalPackageHash?.HashCollected == true &&
        !PackageHashesMatched;

    // 양쪽 로그에서 관측한 제품 코드의 일치 여부
    public bool LogProductCodesMatched =>
        InstallLog?.Session.ProductCode is Guid installCode &&
        RepairLog?.Session.ProductCode is Guid repairCode &&
        installCode == repairCode;

    public int ComparisonCount =>
        EvidenceComparison?.ComparisonCount ?? 0;

    public int MatchCount =>
        EvidenceComparison?.MatchCount ?? 0;

    public int DifferenceCount =>
        EvidenceComparison?.DifferenceCount ?? 0;

    public int UnavailableCount =>
        EvidenceComparison?.UnavailableCount ?? 0;

    public bool DifferencesDetected =>
        DifferenceCount > 0;

    public bool ObservationComparisonPerformed =>
        EvidenceComparison is not null &&
        MatchCount + DifferenceCount > 0;

    // 패키지 해시와 과거 실행 로그의 관계는 별도 검증 필요
    public bool PackageIdentityVerified => false;

    public bool HistoricalPackageContentVerified => false;

    public bool ExecutionSessionsVerified => false;

    public bool ActualExecutionDifferenceVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
