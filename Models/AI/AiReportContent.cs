namespace MSIRiskAnalyzer;

public sealed class AiReportContent
{
    // 기존 분석 결과에 대한 AI 보조 요약
    public string Summary { get; init; } = "";

    // 기존 위험 판정에 대한 AI 보조 설명
    public string RiskExplanation { get; init; } = "";

    public IReadOnlyList<AiEvidenceExplanation>
        EvidenceExplanations { get; init; } =
            Array.Empty<AiEvidenceExplanation>();

    public IReadOnlyList<string>
        Recommendations { get; init; } =
            Array.Empty<string>();

    public IReadOnlyList<string>
        Limitations { get; init; } =
            Array.Empty<string>();
}
