namespace MSIRiskAnalyzer;

public enum SysmonCollectionStatus
{
    NotCollected,
    Completed,
    NoEvents,
    Partial,
    AccessRestricted,
    LogUnavailable,
    InvalidOptions,
    Failed
}

// 이벤트 수집 상태와 제한 사항을 관리
public sealed class SysmonCollectionResult
{
    public SysmonCollectionStatus Status { get; set; }

    public string Reason { get; set; } = "";

    public string LogName { get; set; } =
        "Microsoft-Windows-Sysmon/Operational";

    public DateTimeOffset? StartTimeUtc { get; set; }

    public DateTimeOffset? EndTimeUtc { get; set; }

    public DateTimeOffset? CollectionStartedUtc { get; set; }

    public DateTimeOffset? CollectionEndedUtc { get; set; }

    public int MaxEvents { get; set; }

    public int ReadRecordCount { get; set; }

    public int ParseFailureCount { get; set; }

    public bool LimitReached { get; set; }

    public bool QueryExhausted { get; set; }

    public List<int> RequestedEventIds { get; } = new();

    public List<SysmonEventInfo> Events { get; } = new();

    public List<string> Errors { get; } = new();

    public List<string> Limitations { get; } = new();

    public int CollectedEventCount => Events.Count;

    // 로그 조회만 수행하며 원본 로그를 변경하지 않음
    public bool LogModified => false;

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;
}
