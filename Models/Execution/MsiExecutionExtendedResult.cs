namespace MSIRiskAnalyzer;

// ?袁⑹삺 ???텕筌왖?? 嚥≪뮄?????쀫? ??명??類ｋ궖 ??쑨???怨밴묶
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

// Sysmon 鈺곌퀬????볦퍢 甕곕뗄??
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

    // ?????筌왖??鈺곌퀬??甕곕뗄???흭 ??쇱젫 ??쎈뻬 ??볦퍢?? ?袁⑤뻷
    public bool IsValid =>
        StartUtc < EndUtc &&
        EndUtc - StartUtc <= TimeSpan.FromHours(24) &&
        EndUtc <= DateTimeOffset.UtcNow;
}

// 筌왖????볦퍢 甕곕뗄???Sysmon ?온筌?野껉퀗??
public sealed class MsiExecutionSysmonObservation
{
    public MsiExecutionObservationWindow? Window
        { get; internal set; }


        // MSI Binary DLL ?怨????브쑴苑?野껉퀗??
    public List<MsiBinaryRuntimeEvidenceResult> BinaryRuntimeEvidence
        { get; } = new();

    // MSI Binary 통합 런타임 검증 결과
    public List<MsiBinaryRuntimeCompleteResult> BinaryRuntimeCompleteEvidence
        { get; } = new();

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

    // ??륁춿 ?袁⑥┷?? ??쇱젫 ??쎈뻬 ?紐꾨?野꺜筌앹빘? 癰귢쑨而?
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

// 疫꿸퀣?????? ??쑨??野껉퀗????곕떽? 筌앹빓援끿몴??怨뚭퍙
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

    // ?袁⑹삺 ??쀫? ?꾨뗀諭???깊뒄???⑥눊援????텕筌왖 ??덉뵬?源놁벥 筌앹빓援끻첎? ?袁⑤뻷
    public bool HistoricalPackageIdentityVerified => false;

    public bool ExecutionSessionsVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
