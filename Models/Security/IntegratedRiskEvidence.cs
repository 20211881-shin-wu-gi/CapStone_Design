namespace MSIRiskAnalyzer;

// 하나의 위험 판정 조건과 관련 증거를 저장
public sealed class IntegratedRiskEvidence
{
    public string EvidenceId { get; init; }
        = Guid.NewGuid().ToString("N");

    public IntegratedRiskEvidenceKind Kind { get; init; }
        = IntegratedRiskEvidenceKind.Unknown;

    public IntegratedRiskEvidenceSource Source { get; init; }
        = IntegratedRiskEvidenceSource.Unknown;

    public IntegratedRiskEvidenceStatus Status
        { get; internal set; }
        = IntegratedRiskEvidenceStatus.NotEvaluated;

    // 판정에 사용된 MSI 및 CustomAction 식별 정보
    public string MsiPath { get; init; } = "";

    public string ProductCode { get; init; } = "";

    public string ActionName { get; init; } = "";

    public string TargetPath { get; init; } = "";

    // 원본 증거의 식별자 및 참조 정보
    public string SourceEvidenceId { get; init; } = "";

    public string SourceReference { get; init; } = "";

    public string Reason { get; internal set; } = "";

    public DateTimeOffset? ObservedAtUtc { get; init; }

    // 과거 실행 증거와 현재 접근 검사 결과를 구분
    public bool IsHistoricalEvidence { get; init; }

    // 예상 경로와 실제 검사 경로를 구분
    public bool IsEstimatedPath { get; init; }

    // 해당 판정 조건에 증거가 반드시 필요한지 표시
    public bool IsRequired { get; init; }

    // 대상과 증거의 연관성 확인 여부
    public bool PackageIdentityLinked
        { get; internal set; }

    public bool ActionIdentityLinked
        { get; internal set; }

    public bool TargetIdentityLinked
        { get; internal set; }

    // 판정 조건 충족과 취약점 확정 검증은 별개
    public bool ConditionSatisfied =>
        Status == IntegratedRiskEvidenceStatus.Satisfied;

    public bool HasConflict =>
        Status == IntegratedRiskEvidenceStatus.Conflicting;

    public List<string> Limitations { get; } = new();

    // 개별 증거만으로 비인가 권한상승을 확정하지 않음
    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool FileContentModified => false;
}
