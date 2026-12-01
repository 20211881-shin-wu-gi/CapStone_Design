using System;
using System.Collections.Generic;
using System.Linq;

namespace MSIRiskAnalyzer;

// 무결성 수집 대상
public sealed class EvidenceIntegrityTarget
{
    public string FilePath { get; init; } = "";

    public EvidenceFileKind FileKind { get; init; }

    public string Description { get; init; } = "";
}

// 기준 스냅샷과 수집 대상을 하나의 세션으로 관리
public sealed class EvidenceIntegritySession
{
    public Guid SessionId { get; } = Guid.NewGuid();

    public DateTimeOffset CreatedUtc { get; }
        = DateTimeOffset.UtcNow;

    public DateTimeOffset? BaselineCompletedUtc
        { get; internal set; }

    public long MaxFileSize { get; internal set; }

    public int RequestedTargetCount { get; internal set; }

    public int InvalidTargetCount { get; internal set; }

    public int DuplicateTargetCount { get; internal set; }

    public bool TargetLimitReached { get; internal set; }

    internal List<EvidenceSnapshot> BaselineItems
        { get; } = new();

    public IReadOnlyList<EvidenceSnapshot> Baselines =>
        BaselineItems.AsReadOnly();

    public int BaselineCount => BaselineItems.Count;

    public int CollectedBaselineCount =>
        BaselineItems.Count(x => x.HashCollected);

    public int UnavailableBaselineCount =>
        BaselineCount - CollectedBaselineCount;

    public bool BaselineCaptureCompleted =>
        BaselineCompletedUtc.HasValue;

    // 기준 스냅샷은 현재 프로그램 세션에만 보관
    public bool Persisted => false;

    public bool BaselineAuthenticityVerified => false;

    public bool RiskVerdictChanged => false;
}
