using System;
using System.Collections.Generic;
using System.Linq;

namespace MSIRiskAnalyzer;

// 통합 무결성 분석 상태
public enum EvidenceIntegritySessionStatus
{
    NotAnalyzed,
    BaselineCaptured,
    AllMatched,
    ChangesDetected,
    Partial,
    Unavailable
}

// 세션 단위의 증거 무결성 분석 결과
public sealed class EvidenceIntegritySessionResult
{
    public Guid SessionId { get; internal set; }

    public EvidenceIntegritySessionStatus Status
        { get; internal set; }

    public string Reason { get; internal set; } = "";

    public EvidenceIntegritySession? Session
        { get; internal set; }

    public DateTimeOffset AnalysisStartedUtc
        { get; internal set; }

    public DateTimeOffset? AnalysisCompletedUtc
        { get; internal set; }

    internal List<EvidenceIntegrityResult> ComparisonItems
        { get; } = new();

    public IReadOnlyList<EvidenceIntegrityResult> Comparisons =>
        ComparisonItems.AsReadOnly();

    public int TargetCount =>
        Session?.BaselineCount ?? 0;

    public int ComparisonCount =>
        ComparisonItems.Count;

    public int MatchCount =>
        ComparisonItems.Count(x =>
            x.Status == EvidenceIntegrityStatus.Match);

    public int MismatchCount =>
        ComparisonItems.Count(x =>
            x.Status == EvidenceIntegrityStatus.Mismatch);

    public int UnavailableCount =>
        ComparisonItems.Count(x =>
            x.Status == EvidenceIntegrityStatus.BaselineUnavailable ||
            x.Status == EvidenceIntegrityStatus.CurrentUnavailable);

    public int InvalidCount =>
        ComparisonItems.Count(x =>
            x.Status == EvidenceIntegrityStatus.InvalidEvidence ||
            x.Status == EvidenceIntegrityStatus.IdentityMismatch);

    public int MetadataDifferenceCount =>
        ComparisonItems.Count(x =>
            x.ComparisonPerformed &&
            x.LastWriteTimeMatched == false);

    public int AccessRestrictedCount =>
        ComparisonItems.Count(x =>
            x.Baseline?.CollectionStatus ==
                EvidenceFileHashStatus.AccessRestricted ||
            x.Current?.CollectionStatus ==
                EvidenceFileHashStatus.AccessRestricted);

    public bool AllBaselineContentsMatched =>
        Status == EvidenceIntegritySessionStatus.AllMatched &&
        TargetCount > 0 &&
        MatchCount == TargetCount;

    public bool ContentChangesDetected =>
        MismatchCount > 0;

    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool HistoricalExecutionContentVerified => false;

    public bool FileIdentityVerified => false;

    public bool FileContentModified => false;

    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool RiskVerdictChanged => false;

    public List<string> Limitations { get; } = new();
}
