namespace MSIRiskAnalyzer;

// 프로세스 관계 분석 상태
public enum DynamicProcessRelationStatus
{
    NotAnalyzed,
    LinkedIndicators,
    MissingEvidence,
    AccessRestricted,
    DifferentComputer,
    GuidMismatch,
    InvalidChronology,
    Ambiguous,
    Invalid
}

// 부모와 자식 프로세스의 관계 분석 결과
public sealed class DynamicProcessRelationResult
{
    public string ParentEvidenceId { get; init; } = "";

    public string ChildEvidenceId { get; init; } = "";

    public DynamicProcessRelationStatus Status
    {
        get;
        internal set;
    }

    public string Reason { get; internal set; } = "";

    public bool ComputerMatched { get; internal set; }

    public bool ProcessGuidMatched { get; internal set; }

    public bool ChronologyConsistent { get; internal set; }

    public TimeSpan? ExecutionTimeDifference
    {
        get;
        internal set;
    }

    public List<string> Limitations { get; } = new();

    // 기록상 관계 일치와 실제 권한상승 검증을 구분
    public bool ProcessRelationshipSupported =>
        Status == DynamicProcessRelationStatus.LinkedIndicators;

    public bool ExecutionSessionVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool RiskVerdictChanged => false;
}

// 실행 증거 타임라인의 개별 항목
public sealed class DynamicEvidenceTimelineEntry
{
    public string EvidenceId { get; init; } = "";

    public DynamicEvidenceSource Source { get; init; }

    public DynamicEvidenceStatus Status { get; init; }

    public DateTimeOffset? TimestampUtc { get; init; }

    public string Description { get; init; } = "";

    public string SourceReference { get; init; } = "";

    public string TargetPath { get; init; } = "";

    public string ExecutionUser { get; init; } = "";

    public string ComputerName { get; init; } = "";

    public bool IsHistoricalEvidence { get; init; }

    public bool RuntimeExecutionObserved { get; init; }
}

// 실행 시각이 확인된 증거와 확인되지 않은 증거를 분리
public sealed class DynamicEvidenceTimelineResult
{
    public List<DynamicEvidenceTimelineEntry> TimedEntries
        { get; } = new();

    public List<DynamicEvidenceTimelineEntry> UntimedEntries
        { get; } = new();

    public List<string> Limitations { get; } = new();

    public int InputCount { get; internal set; }

    public int InvalidEntryCount { get; internal set; }

    public int DuplicateEvidenceCount { get; internal set; }

    public int TimedCount => TimedEntries.Count;

    public int UntimedCount => UntimedEntries.Count;

    public int TotalCount => TimedCount + UntimedCount;

    public bool ExecutionSessionVerified => false;

    public bool RiskVerdictChanged => false;
}
