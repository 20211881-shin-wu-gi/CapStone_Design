using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// AI 설명의 기본적인 품질 문제를 별도로 검사
// 자연어의 전체 의미 정확성을 보장하는 검증기는 아님
internal static class AiSemanticQualityValidator
{
    public const string ValidatorVersion = "1.0.0";

    public static IReadOnlyList<string> Validate(
        AiReportContent content)
    {
        ArgumentNullException.ThrowIfNull(content);

        var warnings = new List<string>();

        // 요약과 위험 설명이 동일한 문장인지 검사
        string summary = Normalize(content.Summary);
        string riskExplanation = Normalize(content.RiskExplanation);

        if (!string.IsNullOrWhiteSpace(summary) &&
            summary == riskExplanation)
        {
            warnings.Add(
                "SummaryRiskExplanationRepeated");
        }

        // 일반적인 안내 문구만 생성된 경우를 검사
        string[] genericPhrases =
        {
            "기존 분석 결과 요약",
            "기존 위험 판정의 원인 설명",
            "방어적인 개선 또는 추가 확인 방안",
            "추가 검토가 필요합니다"
        };

        foreach (string phrase in genericPhrases)
        {
            if (ContainsGenericPhrase(content.Summary, phrase) ||
                ContainsGenericPhrase(content.RiskExplanation, phrase))
            {
                warnings.Add(
                    "GenericExplanationDetected");
                break;
            }
        }

        // 대응 방안의 중복 여부 검사
        var recommendationSet = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (string recommendation in content.Recommendations)
        {
            string normalized = Normalize(recommendation);

            if (string.IsNullOrWhiteSpace(normalized))
                continue;

            if (!recommendationSet.Add(normalized))
            {
                warnings.Add(
                    "DuplicateRecommendationDetected");

                break;
            }
        }

        // 분석 한계의 중복 여부 검사
        var limitationSet = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (string limitation in content.Limitations)
        {
            string normalized = Normalize(limitation);

            if (string.IsNullOrWhiteSpace(normalized))
                continue;

            if (!limitationSet.Add(normalized))
            {
                warnings.Add(
                    "DuplicateLimitationDetected");

                break;
            }
        }

        return Array.AsReadOnly(
            warnings.Distinct(StringComparer.Ordinal).ToArray());
    }

    // 공백과 문장부호를 정규화하여 중복 여부 비교
    private static string Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "";

        return Regex.Replace(
            value.Trim().ToLowerInvariant(),
            @"[\s\p{P}\p{S}]+",
            "");
    }

    // 일반적인 문구가 실제 설명에 포함되어 있는지 확인
    private static bool ContainsGenericPhrase(
        string? text,
        string phrase)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;

        return text.Contains(
            phrase,
            StringComparison.OrdinalIgnoreCase);
    }
}
