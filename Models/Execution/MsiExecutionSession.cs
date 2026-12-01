namespace MSIRiskAnalyzer;

// 실행 세션 분석 상태
public enum MsiExecutionSessionStatus
{
    NotAnalyzed,
    Available,
    Partial,
    InsufficientEvidence,
    AccessRestricted,
    Invalid,
    Failed
}

// MSI 실행 결과
public enum MsiExecutionOutcome
{
    Unknown,
    Success,
    SuccessRebootRequired,
    SuccessRebootInitiated,
    Cancelled,
    Failed
}

// 실행 세션별 증거 수집 상태
public enum MsiSessionEvidenceStatus
{
    NotCollected,
    Available,
    Partial,
    NotFound,
    AccessRestricted,
    Invalid,
    Failed
}

// 설치 및 복구 과정에서 공통으로 사용하는 세션 모델
public sealed class MsiExecutionSession
{
    // 분석 시스템 내부의 세션 식별자
    public Guid SessionId { get; } = Guid.NewGuid();

    public DateTimeOffset CreatedUtc { get; } =
        DateTimeOffset.UtcNow;

    public MsiExecutionSessionStatus Status
        { get; internal set; }

    public string Reason
        { get; internal set; } = "";

    // 사용자가 지정한 예상 실행 유형
    public MsiExecutionOperation ExpectedOperation
        { get; internal set; }

    // 증거에서 분류한 실행 요청 유형
    public MsiExecutionOperationResult? OperationResult
        { get; internal set; }

    public MsiExecutionOperation ObservedOperation =>
        OperationResult?.Operation ??
        MsiExecutionOperation.Unknown;

    // MSI 패키지 식별 정보
    public string MsiPath
        { get; internal set; } = "";

    public string ProductName
        { get; internal set; } = "";

    public string ProductVersion
        { get; internal set; } = "";

    public Guid? ProductCode
        { get; internal set; }

    public Guid? PackageCode
        { get; internal set; }

    public string PackageSha256
        { get; internal set; } = "";

    // 실행 요청 계정과 실제 실행 계정을 구분
    public string ComputerName
        { get; internal set; } = "";

    public string RequestUser
        { get; internal set; } = "";

    public string RequestUserSid
        { get; internal set; } = "";

    public Guid? RequestProcessGuid
        { get; internal set; }

    // 실제 실행 관측 시간
    public DateTimeOffset? StartedUtc
        { get; internal set; }

    public DateTimeOffset? EndedUtc
        { get; internal set; }

    public bool HasValidTimeRange =>
        StartedUtc.HasValue &&
        EndedUtc.HasValue &&
        StartedUtc.Value <= EndedUtc.Value;

    public TimeSpan? Duration =>
        HasValidTimeRange
            ? EndedUtc!.Value - StartedUtc!.Value
            : null;

    public MsiExecutionOutcome Outcome
        { get; internal set; }

    public int? ExitCode
        { get; internal set; }

    // 세션별 증거 출처
    public string MsiLogPath
        { get; internal set; } = "";

    public string MsiLogSha256
        { get; internal set; } = "";

    public MsiSessionEvidenceStatus MsiLogStatus
        { get; internal set; }

    public MsiSessionEvidenceStatus SysmonStatus
        { get; internal set; }

    public MsiSessionEvidenceStatus CanaryStatus
        { get; internal set; }

    public MsiSessionEvidenceStatus IntegrityStatus
        { get; internal set; }

    // 수집된 증거의 관측 개수
    public int CustomActionObservationCount
        { get; internal set; }

    public int ProcessObservationCount
        { get; internal set; }

    public int SystemExecutionObservationCount
        { get; internal set; }

    public List<string> Limitations
        { get; } = new();

    public List<string> Warnings
        { get; } = new();

    public bool ExpectedOperationMatches =>
        ExpectedOperation != MsiExecutionOperation.Unknown &&
        ExpectedOperation != MsiExecutionOperation.Ambiguous &&
        OperationResult?.OperationClassified == true &&
        ExpectedOperation == ObservedOperation;

    // 세션 모델 생성 자체는 검증 성공을 의미하지 않음
    public bool PackageIdentityVerified => false;

    public bool RequestUserVerified => false;

    public bool ExecutionSessionVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;

    public bool RiskVerdictChanged => false;

    public bool FileContentModified => false;
}
