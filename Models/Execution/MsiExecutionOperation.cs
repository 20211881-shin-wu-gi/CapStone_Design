namespace MSIRiskAnalyzer;

// MSI 실행 요청 유형
public enum MsiExecutionOperation
{
    Unknown,
    Install,
    Repair,
    Uninstall,
    AdministrativeInstall,
    Advertisement,
    Patch,
    Service,
    Ambiguous
}

// 실행 유형을 판단한 증거 출처
public enum MsiExecutionOperationSource
{
    Unknown,
    UserSelection,
    CommandLineArguments,
    MsiLog,
    Sysmon,
    CombinedEvidence
}

// 실행 유형 분류 상태
public enum MsiExecutionClassificationStatus
{
    NotAnalyzed,
    Classified,
    InsufficientEvidence,
    ConflictingEvidence,
    InvalidInput
}

// 실행 유형 분류 결과
public sealed class MsiExecutionOperationResult
{
    public MsiExecutionOperation Operation
        { get; internal set; }

    public MsiExecutionOperationSource Source
        { get; internal set; }

    public MsiExecutionClassificationStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    public List<MsiExecutionOperation> Candidates
        { get; } = new();

    public List<string> Indicators
        { get; } = new();

    public List<string> Limitations
        { get; } = new();

    public bool OperationClassified =>
        Status == MsiExecutionClassificationStatus.Classified;

    // 명령줄 분류만으로 실제 작업을 확정하지 않음
    public bool ActualOperationVerified => false;

    public bool RuntimeExecutionVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;
}
