namespace MSIRiskAnalyzer;

// 증거가 수집된 원본 분석 모듈
public enum DynamicEvidenceSource
{
    Unknown,
    MsiStaticAnalysis,
    AclAnalysis,
    EffectiveAccess,
    MsiLog,
    Sysmon,
    Canary
}

// 개별 증거의 수집 및 분석 상태
public enum DynamicEvidenceStatus
{
    NotCollected,
    Available,
    Partial,
    NotFound,
    AccessRestricted,
    Invalid,
    Failed
}

// 서로 다른 분석 모듈의 공통 증거 구조
public sealed class DynamicEvidenceInfo
{
    public string EvidenceId { get; init; } = "";

    public DynamicEvidenceSource Source { get; init; }

    public DynamicEvidenceStatus Status { get; init; }

    public string Description { get; init; } = "";

    public string SourceReference { get; init; } = "";

    public string MsiPath { get; init; } = "";

    public string ProductCode { get; init; } = "";

    public string ActionName { get; init; } = "";

    public string TargetPath { get; init; } = "";

    public string ExecutionUser { get; init; } = "";

    public string ExecutionUserSid { get; init; } = "";

    public DateTimeOffset? TimestampUtc { get; init; }

    public Guid? ProcessGuid { get; init; }

    public Guid? ParentProcessGuid { get; init; }

    public string ComputerName { get; init; } = "";

    // 정적 추정 경로와 실제 관측 경로를 구분
    public bool IsEstimatedPath { get; init; }

    // 과거 실행 증거와 현재 접근 상태를 구분
    public bool IsHistoricalEvidence { get; init; }

    public bool RuntimeExecutionObserved { get; init; }

    public bool UserWriteAccessObserved { get; init; }

    public List<string> Limitations { get; } = new();
}
