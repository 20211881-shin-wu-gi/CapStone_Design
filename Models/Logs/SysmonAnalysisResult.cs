namespace MSIRiskAnalyzer;

public enum SysmonEventCategory
{
    Unknown,
    Process,
    File,
    Registry,
    ImageLoad
}

public enum SysmonAccountKind
{
    Unknown,
    System,
    LocalService,
    NetworkService,
    OtherAccount
}

public enum SysmonProcessLinkStatus
{
    NotApplicable,
    MissingGuid,
    ParentNotCollected,
    AmbiguousParent,
    InvalidRelationship,
    Linked
}

// 개별 이벤트의 분류 및 관계 분석 결과
public sealed class SysmonAnalyzedEvent
{
    public SysmonEventInfo Event { get; set; } = new();

    public SysmonEventCategory Category { get; set; }

    public SysmonAccountKind AccountKind { get; set; }

    public string EventName { get; set; } = "";

    public bool IsMsiProcessCandidate { get; set; }

    public bool IsMsiDescendantCandidate { get; set; }

    public SysmonProcessLinkStatus ParentLinkStatus { get; set; }

    public long? LinkedParentRecordId { get; set; }

    public string LinkedParentImage { get; set; } = "";

    public List<string> Warnings { get; } = new();
}

// 전체 Sysmon 분석 결과
public sealed class SysmonAnalysisResult
{
    public SysmonCollectionResult? Collection { get; set; }

    public List<SysmonAnalyzedEvent> Events { get; } = new();

    public List<string> Limitations { get; } = new();

    public int TotalEventCount => Events.Count;

    public int ProcessEventCount =>
        Events.Count(e =>
            e.Category == SysmonEventCategory.Process);

    public int FileEventCount =>
        Events.Count(e =>
            e.Category == SysmonEventCategory.File);

    public int RegistryEventCount =>
        Events.Count(e =>
            e.Category == SysmonEventCategory.Registry);

    public int ImageLoadEventCount =>
        Events.Count(e =>
            e.Category == SysmonEventCategory.ImageLoad);

    public int SystemEventCount =>
        Events.Count(e =>
            e.AccountKind == SysmonAccountKind.System);

    public int MsiProcessCandidateCount =>
        Events.Count(e => e.IsMsiProcessCandidate);

    public int MsiDescendantCandidateCount =>
        Events.Count(e => e.IsMsiDescendantCandidate);

    public int LinkedParentCount =>
        Events.Count(e =>
            e.ParentLinkStatus ==
                SysmonProcessLinkStatus.Linked);

    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;
}
