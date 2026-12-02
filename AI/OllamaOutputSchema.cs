using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

public static class OllamaOutputSchema
{
    public const int MaxEvidenceReferences = AiInputSelectionPolicy.MaxTotalEvidence;

    // 증거 식별자의 허용 형식
    private static readonly Regex ReferencePattern = new(
        @"\AA[0-9]{3}-E[0-9]{3}\z",
        RegexOptions.CultureInvariant);

    public static object Build(
        IEnumerable<string> evidenceReferences)
    {
        ArgumentNullException.ThrowIfNull(evidenceReferences);

        var references = evidenceReferences
            .Take(MaxEvidenceReferences + 1)
            .ToArray();

        if (references.Length > MaxEvidenceReferences)
        {
            throw new ArgumentException(
                "허용된 증거 식별자 개수를 초과했습니다.");
        }

        if (references.Any(reference =>
            string.IsNullOrWhiteSpace(reference) ||
            !ReferencePattern.IsMatch(reference)))
        {
            throw new ArgumentException(
                "유효하지 않은 증거 식별자가 존재합니다.");
        }

        if (references.Distinct(StringComparer.Ordinal).Count()
            != references.Length)
        {
            throw new ArgumentException(
                "중복된 증거 식별자가 존재합니다.");
        }

        // 증거가 없는 분석 결과도 처리
        object referenceSchema = references.Length == 0
            ? new
            {
                type = "string"
            }
            : new
            {
                type = "string",
                @enum = references
            };

        // 출력 가능한 필드와 데이터 형식 제한
        return new
        {
            type = "object",
            additionalProperties = false,

            required = new[]
            {
                "summary",
                "riskExplanation",
                "evidenceExplanations",
                "recommendations",
                "limitations"
            },

            properties = new
            {
                summary = TextSchema(1500),

                riskExplanation = TextSchema(1500),

                evidenceExplanations = new
                {
                    type = "array",
                    minItems = references.Length,
                    maxItems = references.Length,

                    items = new
                    {
                        type = "object",
                        additionalProperties = false,

                        required = new[]
                        {
                            "reference",
                            "explanation"
                        },

                        properties = new
                        {
                            reference = referenceSchema,
                            explanation = TextSchema(1000)
                        }
                    }
                },

                recommendations = TextArraySchema(minItems: 0),

                limitations = TextArraySchema()
            }
        };
    }

    private static object TextSchema(int maxLength)
    {
        return new
        {
            type = "string",
            minLength = 1,
            maxLength
        };
    }

    private static object TextArraySchema(int minItems = 1)
    {
        return new
        {
            type = "array",
            minItems,
            maxItems = 3,
            items = TextSchema(500)
        };
    }
}
