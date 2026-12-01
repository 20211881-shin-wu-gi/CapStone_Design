namespace MSIRiskAnalyzer;

// 현재 패키지와 로그의 제품 식별 정보 비교 상태
public enum MsiExecutionIdentityStatus
{
    NotAnalyzed,
    ProductCodesMatched,
    ProductCodeConflict,
    InsufficientEvidence,
    AccessRestricted,
    PackageContentChanged,
    Failed
}

// Sysmon 조회 시간 범위
public sealed class MsiExecutionObservationWindow
{
    public DateTimeOffset StartUtc { get; }

    public DateTimeOffset EndUtc { get; }

    public MsiExecutionObservationWindow(
        DateTimeOffset startUtc,
        DateTimeOffset endUtc)
    {
        StartUtc = startUtc.ToUniversalTime();
        EndUtc = endUtc.ToUniversalTime();
    }

    // 사용자 지정 조회 범위이며 실제 실행 시간은 아님
    public bool IsValid =>
        StartUtc < EndUtc &&
        EndUtc - StartUtc <= TimeSpan.FromHours(24) &&
        EndUtc <= DateTimeOffset.UtcNow;
}

// 지정 시간 범위의 Sysmon 관측 결과
public sealed class MsiExecutionSysmonObservation
{
    public MsiExecutionObservationWindow? Window
        { get; internal set; }

    public SysmonCollectionStatus CollectionStatus
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public int CollectedEventCount
        { get; internal set; }

    public int MsiProcessCount
        { get; internal set; }

    public int MsiDescendantCount
        { get; internal set; }

    public int MsiRelatedProcessCount
        { get; internal set; }

    public int SystemMsiProcessCount
        { get; internal set; }

    public int SystemMsiDescendantCount
        { get; internal set; }

    public int SystemMsiRelatedProcessCount
        { get; internal set; }

    public int LinkedParentCount
        { get; internal set; }

    public bool CollectionLimitReached
        { get; internal set; }

    public bool QueryExhausted
        { get; internal set; }

    public List<string> ObservedAccounts
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    // 수집 완료와 실제 실행 세션 검증은 별개
    public bool CollectionComplete =>
        CollectionStatus ==
            SysmonCollectionStatus.Completed &&
        QueryExhausted &&
        !CollectionLimitReached;

    public bool SystemExecutionObserved =>
        SystemMsiRelatedProcessCount > 0;

    public bool ExecutionSessionVerified => false;

    public bool PackageExecutionLinked => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;
}

// 기존 통합 비교 결과에 추가 증거를 연결
public sealed class MsiExecutionExtendedResult
{
    public MsiExecutionComparisonResult Comparison
        { get; internal set; } = new();

    public MsiExecutionIdentityStatus IdentityStatus
        { get; internal set; }

    public string IdentityReason
        { get; internal set; } = "";

    public Guid? CurrentPackageProductCode
        { get; internal set; }

    public EvidenceFileHashResult? IdentityInitialHash
        { get; internal set; }

    public EvidenceFileHashResult? IdentityFinalHash
        { get; internal set; }

    public MsiExecutionSysmonObservation InstallSysmon
        { get; internal set; } = new();

    public MsiExecutionSysmonObservation RepairSysmon
        { get; internal set; } = new();

    public bool ObservationWindowsValid
        { get; internal set; }

    public List<MsiExecutionEvidenceCheck> SysmonChecks
        { get; } = new();

    public List<string> Warnings
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    public bool CurrentPackageProductCodesMatched =>
        IdentityStatus ==
            MsiExecutionIdentityStatus.ProductCodesMatched;

    public int SysmonComparisonCount =>
        SysmonChecks.Count;

    public int SysmonMatchCount =>
        SysmonChecks.Count(x =>
            x.Status ==
                MsiExecutionEvidenceComparisonStatus.Match);

    public int SysmonDifferenceCount =>
        SysmonChecks.Count(x =>
            x.Status ==
                MsiExecutionEvidenceComparisonStatus
                    .DifferenceObserved);

    public int SysmonUnavailableCount =>
        SysmonComparisonCount -
        SysmonMatchCount -
        SysmonDifferenceCount;

    // 현재 제품 코드 일치는 과거 패키지 동일성의 증거가 아님
    public bool HistoricalPackageIdentityVerified => false;

    public bool ExecutionSessionsVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
