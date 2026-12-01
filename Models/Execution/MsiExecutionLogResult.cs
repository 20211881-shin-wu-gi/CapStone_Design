namespace MSIRiskAnalyzer;

// MSI 실행 로그 분석 결과
public sealed class MsiExecutionLogResult
{
    public MsiExecutionSession Session
        { get; } = new();

    public EvidenceFileHashResult? InitialHash
        { get; internal set; }

    public EvidenceFileHashResult? FinalHash
        { get; internal set; }

    public int LinesRead
        { get; internal set; }

    public bool ReadCompleted
        { get; internal set; }

    public bool CollectionLimitReached
        { get; internal set; }

    public bool LogContentChanged
        { get; internal set; }

    public bool BeforeAfterHashesMatched =>
        InitialHash?.HashCollected == true &&
        FinalHash?.HashCollected == true &&
        string.Equals(
            InitialHash.Sha256,
            FinalHash.Sha256,
            StringComparison.OrdinalIgnoreCase);

    // 로그에 기록된 제품 식별 후보
    public List<Guid> ProductCodeCandidates
        { get; } = new();

    // 로그에 기록된 종료 코드 후보
    public List<int> ExitCodeCandidates
        { get; } = new();

    public List<string> CustomActionNames
        { get; } = new();

    public List<string> ActionStartNames
        { get; } = new();

    public List<string> ActionEndNames
        { get; } = new();

    public List<string> SecurityIndicators
        { get; } = new();

    public bool InstallActionObserved
        { get; internal set; }

    public bool ReinstallPropertyObserved
        { get; internal set; }

    public bool ReinstallModeObserved
        { get; internal set; }

    public bool RemoveAllObserved
        { get; internal set; }

    public bool ElevationRequirementObserved
        { get; internal set; }

    public bool CredentialPromptObserved
        { get; internal set; }

    public bool ElevationPromptDisabledObserved
        { get; internal set; }

    public int ErrorIndicatorCount
        { get; internal set; }

    public int ReturnValueThreeCount
        { get; internal set; }

    public bool LogContentConsistencyObserved =>
        ReadCompleted &&
        BeforeAfterHashesMatched &&
        !LogContentChanged;

    // 해시 일치만으로 증거의 진위를 확정하지 않음
    public bool EvidenceAuthenticityVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool ActualOperationVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;
}
