namespace MSIRiskAnalyzer;

// 통합 분석 수행 상태
public enum DynamicIntegratedAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    InsufficientEvidence,
    AccessRestricted,
    Invalid
}

// 증거 종류별 비교 결과
public sealed class DynamicPolicyComparisonResult
{
    public string FirstEvidenceId { get; init; } = "";

    public string SecondEvidenceId { get; init; } = "";

    public DynamicEvidenceSource FirstSource { get; init; }

    public DynamicEvidenceSource SecondSource { get; init; }

    public DynamicEvidenceAnalysisStatus Status
        { get; internal set; }

    public string Reason { get; internal set; } = "";

    public List<DynamicCorrelationCheck> Checks
        { get; } = new();

    public List<string> Limitations { get; } = new();

    public int MatchCount =>
        Checks.Count(x =>
            x.Status == DynamicCorrelationStatus.Match);

    public int MismatchCount =>
        Checks.Count(x =>
            x.Status == DynamicCorrelationStatus.Mismatch);
}

// 통합 증거 분석 결과
public sealed class DynamicEvidenceAnalysisResult
{
    // 별도로 수행한 파일 무결성 분석 결과
    public EvidenceIntegritySessionResult? FileIntegritySession
        { get; internal set; }

    public bool FileIntegrityAnalysisAttached =>
        FileIntegritySession != null;

    public bool BaselineFileContentsMatched =>
        FileIntegritySession?.AllBaselineContentsMatched == true;

    public bool FileContentChangesDetected =>
        FileIntegritySession?.ContentChangesDetected == true;

    public DynamicIntegratedAnalysisStatus Status
        { get; internal set; }

    public string Reason { get; internal set; } = "";

    public DateTimeOffset AnalysisStartedUtc
        { get; internal set; }

    public DateTimeOffset AnalysisEndedUtc
        { get; internal set; }

    public List<DynamicEvidenceInfo> Evidence
        { get; } = new();

    public List<DynamicPolicyComparisonResult> Comparisons
        { get; } = new();

    public List<DynamicProcessRelationResult> ProcessRelations
        { get; } = new();

    public DynamicEvidenceTimelineResult? Timeline
        { get; internal set; }

    public List<string> Limitations { get; } = new();

    public int InputCount { get; internal set; }

    public int InvalidInputCount { get; internal set; }

    public int DuplicateInputCount { get; internal set; }

    public bool EvidenceLimitReached { get; internal set; }

    public bool ComparisonLimitReached { get; internal set; }

    public int EvidenceCount => Evidence.Count;

    public int AvailableEvidenceCount =>
        Evidence.Count(x =>
            x.Status == DynamicEvidenceStatus.Available);

    public int PartialEvidenceCount =>
        Evidence.Count(x =>
            x.Status == DynamicEvidenceStatus.Partial);

    public int AccessRestrictedCount =>
        Evidence.Count(x =>
            x.Status == DynamicEvidenceStatus.AccessRestricted);

    public int FailedEvidenceCount =>
        Evidence.Count(x =>
            x.Status == DynamicEvidenceStatus.Failed ||
            x.Status == DynamicEvidenceStatus.Invalid);

    public int RuntimeObservationCount =>
        Evidence.Count(x =>
            IsUsable(x) &&
            x.IsHistoricalEvidence &&
            x.RuntimeExecutionObserved);

    public int SystemExecutionObservationCount =>
        Evidence.Count(x =>
            IsUsable(x) &&
            x.IsHistoricalEvidence &&
            x.RuntimeExecutionObserved &&
            x.ExecutionUserSid == "S-1-5-18");

    public int UserWriteObservationCount =>
        Evidence.Count(x =>
            IsUsable(x) &&
            x.Source == DynamicEvidenceSource.EffectiveAccess &&
            !x.IsHistoricalEvidence &&
            x.UserWriteAccessObserved);

    public int ConsistentComparisonCount =>
        Comparisons.Count(x =>
            x.Status ==
                DynamicEvidenceAnalysisStatus.ConsistentIndicators);

    public int ConflictingComparisonCount =>
        Comparisons.Count(x =>
            x.Status ==
                DynamicEvidenceAnalysisStatus.ConflictingIndicators);

    public int LinkedProcessCount =>
        ProcessRelations.Count(x =>
            x.Status ==
                DynamicProcessRelationStatus.LinkedIndicators);

    private static bool IsUsable(DynamicEvidenceInfo item)
    {
        return item.Status == DynamicEvidenceStatus.Available ||
               item.Status == DynamicEvidenceStatus.Partial;
    }

    // 통합 관측 결과와 확정 검증 상태를 분리
    public bool ExecutionSessionVerified => false;

    public bool EvidenceIntegrityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool RiskVerdictChanged => false;
}
