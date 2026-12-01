namespace MSIRiskAnalyzer;

public sealed class AiResponseValidationResult
{
    // 구조 및 증거 참조 검증 성공 여부
    public bool IsValid { get; init; }

    public string ErrorCode { get; init; } = "";

    public string ErrorMessage { get; init; } = "";

    // 검증 성공 시에만 보고서 데이터 반환
    public AiReportContent? Content { get; init; }

    public int ExpectedEvidenceCount { get; init; }

    public int ValidatedEvidenceCount { get; init; }

    // 구조 검증만으로 의미 정확성을 확정하지 않음
    public bool SemanticAccuracyVerified => false;

    // AI 응답에는 위험 판정 변경 기능이 없음
    public bool RiskVerdictChanged => false;
}
