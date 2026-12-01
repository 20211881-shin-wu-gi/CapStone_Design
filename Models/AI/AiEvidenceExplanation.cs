namespace MSIRiskAnalyzer;

public sealed class AiEvidenceExplanation
{
    // 기존 분석 엔진에서 부여한 증거 식별자
    public string Reference { get; init; } = "";

    // AI가 생성한 보조 설명
    public string Explanation { get; init; } = "";

    // 증거 설명의 실제 생성 출처
    public string ExplanationSource { get; init; } = "LLM";

    // 규칙 기반 보호 문장 적용 여부
    public bool IsRuleProtected =>
        string.Equals(
            ExplanationSource,
            "RuleBased",
            StringComparison.Ordinal);
}
