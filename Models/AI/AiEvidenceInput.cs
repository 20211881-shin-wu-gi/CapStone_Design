namespace MSIRiskAnalyzer;

// 증거 원문을 제외한 구조화된 판정 정보
public sealed class AiEvidenceInput
{
    public string EvidenceReference { get; init; } = "";

    public IntegratedRiskEvidenceKind Kind { get; init; }

    public IntegratedRiskEvidenceSource Source { get; init; }

    public IntegratedRiskEvidenceStatus Status { get; init; }

    public bool IsRequired { get; init; }

    public bool IsHistoricalEvidence { get; init; }

    public bool IsEstimatedPath { get; init; }

    public bool PackageIdentityLinked { get; init; }

    public bool ActionIdentityLinked { get; init; }

    public bool TargetIdentityLinked { get; init; }

    public bool ConditionSatisfied { get; init; }

    public bool HasConflict { get; init; }
}
