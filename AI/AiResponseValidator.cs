using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

public static class AiResponseValidator
{
    public const int MaxContentBytes = 256 * 1024;

    public const int MaxSummaryLength = 1500;

    public const int MaxRiskExplanationLength = 1500;

    public const int MaxEvidenceExplanationLength = 1000;

    public const int MaxListItemLength = 500;

    public const int MaxListItems = 3;

    private static readonly string[] RequiredFields =
    {
        "summary",
        "riskExplanation",
        "evidenceExplanations",
        "recommendations",
        "limitations"
    };

    private static readonly string[] EvidenceFields =
    {
        "reference",
        "explanation"
    };

    private static readonly Regex ReferencePattern = new(
        @"\AA[0-9]{3}-E[0-9]{3}\z",
        RegexOptions.CultureInvariant);

    private static readonly Regex KoreanPattern = new(
        "[가-힣]",
        RegexOptions.CultureInvariant);

    public static AiResponseValidationResult Validate(
        OllamaChatResult? response,
        IEnumerable<string>? expectedEvidenceReferences)
    {
        if (response is null)
        {
            return Failure(
                "MissingResponse",
                "AI 통신 결과가 존재하지 않습니다.");
        }

        if (!response.Success)
        {
            return Failure(
                "GenerationFailed",
                "AI 응답 생성에 실패했습니다.");
        }

        if (!string.Equals(
                response.DoneReason,
                "stop",
                StringComparison.Ordinal))
        {
            return Failure(
                "IncompleteGeneration",
                "AI 응답이 정상적으로 종료되지 않았습니다.");
        }

        return ValidateContent(
            response.Content,
            expectedEvidenceReferences);
    }

    public static AiResponseValidationResult ValidateContent(
        string? content,
        IEnumerable<string>? expectedEvidenceReferences)
    {
        // 검증할 증거 식별자 목록 확인
        if (expectedEvidenceReferences is null)
        {
            return Failure(
                "MissingEvidenceReferences",
                "기준 증거 식별자 목록이 존재하지 않습니다.");
        }

        var expectedReferences = expectedEvidenceReferences
            .Take(OllamaOutputSchema.MaxEvidenceReferences + 1)
            .ToArray();

        if (expectedReferences.Length >
            OllamaOutputSchema.MaxEvidenceReferences)
        {
            return Failure(
                "EvidenceReferenceLimitExceeded",
                "기준 증거 식별자 개수 제한을 초과했습니다.");
        }

        var expectedSet = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (var reference in expectedReferences)
        {
            if (string.IsNullOrWhiteSpace(reference) ||
                !ReferencePattern.IsMatch(reference) ||
                !expectedSet.Add(reference))
            {
                return Failure(
                    "InvalidExpectedEvidence",
                    "기준 증거 식별자가 잘못되었거나 중복되었습니다.");
            }
        }

        int expectedCount = expectedSet.Count;

        if (string.IsNullOrWhiteSpace(content))
        {
            return Failure(
                "EmptyContent",
                "AI 응답 내용이 비어 있습니다.",
                expectedCount);
        }

        if (Encoding.UTF8.GetByteCount(content) >
            MaxContentBytes)
        {
            return Failure(
                "ContentTooLarge",
                "AI 응답 크기 제한을 초과했습니다.",
                expectedCount);
        }

        try
        {
            using var document = JsonDocument.Parse(
                content,
                new JsonDocumentOptions
                {
                    MaxDepth = 32,
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow
                });

            var root = document.RootElement;

            // 필수 필드, 추가 필드 및 중복 필드 확인
            if (!HasExactFields(root, RequiredFields))
            {
                return Failure(
                    "InvalidRootFields",
                    "AI 응답의 필수 필드가 누락되었거나 "
                    + "허용되지 않은 필드가 존재합니다.",
                    expectedCount);
            }

            if (!TryReadText(
                    root,
                    "summary",
                    MaxSummaryLength,
                    out var summary))
            {
                return Failure(
                    "InvalidSummary",
                    "AI 분석 요약 형식이 올바르지 않습니다.",
                    expectedCount);
            }

            if (!TryReadText(
                    root,
                    "riskExplanation",
                    MaxRiskExplanationLength,
                    out var riskExplanation))
            {
                return Failure(
                    "InvalidRiskExplanation",
                    "AI 위험 원인 설명 형식이 올바르지 않습니다.",
                    expectedCount);
            }

            var evidenceArray = root.GetProperty(
                "evidenceExplanations");

            if (evidenceArray.ValueKind != JsonValueKind.Array ||
                evidenceArray.GetArrayLength() != expectedCount)
            {
                return Failure(
                    "InvalidEvidenceCount",
                    "AI 증거 설명 개수가 기준 증거 개수와 "
                    + "일치하지 않습니다.",
                    expectedCount);
            }

            var explanations =
                new List<AiEvidenceExplanation>();

            var seenReferences = new HashSet<string>(
                StringComparer.Ordinal);

            foreach (var item in evidenceArray.EnumerateArray())
            {
                if (!HasExactFields(item, EvidenceFields))
                {
                    return Failure(
                        "InvalidEvidenceFields",
                        "AI 증거 설명의 필드 형식이 "
                        + "올바르지 않습니다.",
                        expectedCount,
                        explanations.Count);
                }

                var referenceValue = item.GetProperty(
                    "reference");

                if (referenceValue.ValueKind !=
                    JsonValueKind.String)
                {
                    return Failure(
                        "InvalidEvidenceReference",
                        "AI 증거 식별자 형식이 "
                        + "올바르지 않습니다.",
                        expectedCount,
                        explanations.Count);
                }

                var reference =
                    referenceValue.GetString() ?? "";

                if (!expectedSet.Contains(reference))
                {
                    return Failure(
                        "UnknownEvidenceReference",
                        "입력에 존재하지 않는 증거 식별자가 "
                        + "포함되었습니다.",
                        expectedCount,
                        explanations.Count);
                }

                if (!seenReferences.Add(reference))
                {
                    return Failure(
                        "DuplicateEvidenceReference",
                        "중복된 증거 식별자가 포함되었습니다.",
                        expectedCount,
                        explanations.Count);
                }

                if (!TryReadText(
                        item,
                        "explanation",
                        MaxEvidenceExplanationLength,
                        out var explanation))
                {
                    return Failure(
                        "InvalidEvidenceExplanation",
                        "AI 증거 설명 내용이 "
                        + "올바르지 않습니다.",
                        expectedCount,
                        explanations.Count);
                }

                explanations.Add(
                    new AiEvidenceExplanation
                    {
                        Reference = reference,
                        Explanation = explanation
                    });
            }

            // 모든 기준 증거가 정확히 한 번씩 포함되었는지 확인
            if (!expectedSet.SetEquals(seenReferences))
            {
                return Failure(
                    "MissingEvidenceReference",
                    "일부 기준 증거의 설명이 누락되었습니다.",
                    expectedCount,
                    explanations.Count);
            }

            if (!TryReadTextArray(
                    root,
                    "recommendations",
                    out var recommendations,
                    out var recommendationFailure,
                    allowEmpty: true,
                    removeDuplicates: true))
            {
                return Failure(
                    "InvalidRecommendations:" + recommendationFailure,
                    "AI 대응 방안 검증 실패: " + recommendationFailure,
                    expectedCount,
                    explanations.Count);
            }

            if (!TryReadTextArray(
                    root,
                    "limitations",
                    out var limitations,
                    out var limitationsFailure))
            {
                return Failure(
                    "InvalidLimitations:" + limitationsFailure,
                    "AI 분석 한계 검증 실패: " + limitationsFailure,
                    expectedCount,
                    explanations.Count);
            }

            // 모델이 반환한 순서가 아닌 기존 증거 순서 유지
            var explanationMap = explanations.ToDictionary(
                item => item.Reference,
                StringComparer.Ordinal);

            var orderedExplanations = expectedReferences
                .Select(reference => explanationMap[reference])
                .ToArray();

            // 검증을 통과한 데이터만 반환
            return new AiResponseValidationResult
            {
                IsValid = true,

                ExpectedEvidenceCount = expectedCount,

                ValidatedEvidenceCount =
                    orderedExplanations.Length,

                Content = new AiReportContent
                {
                    Summary = summary,

                    RiskExplanation = riskExplanation,

                    EvidenceExplanations =
                        Array.AsReadOnly(orderedExplanations),

                    Recommendations =
                        Array.AsReadOnly(recommendations),

                    Limitations =
                        Array.AsReadOnly(limitations)
                }
            };
        }
        catch (JsonException)
        {
            return Failure(
                "InvalidJson",
                "AI 응답을 JSON으로 처리할 수 없습니다.",
                expectedCount);
        }
    }

    private static bool HasExactFields(
        JsonElement element,
        IEnumerable<string> requiredFields)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var expected = requiredFields.ToHashSet(
            StringComparer.Ordinal);

        var actual = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (var property in element.EnumerateObject())
        {
            // 알 수 없는 필드 및 중복 필드 차단
            if (!expected.Contains(property.Name) ||
                !actual.Add(property.Name))
            {
                return false;
            }
        }

        return expected.SetEquals(actual);
    }

    private static bool TryReadText(
        JsonElement element,
        string propertyName,
        int maxLength,
        out string text)
    {
        text = "";

        if (!element.TryGetProperty(
                propertyName,
                out var value))
        {
            return false;
        }

        return TryReadTextValue(
            value,
            maxLength,
            out text);
    }

    private static bool TryReadTextValue(
        JsonElement value,
        int maxLength,
        out string text)
    {
        text = "";

        if (value.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var rawText = value.GetString() ?? "";

        if (string.IsNullOrWhiteSpace(rawText) ||
            rawText.Length > maxLength ||
            !KoreanPattern.IsMatch(rawText))
        {
            return false;
        }

        // 불필요한 제어 문자 및 표시 방향 조작 문자 차단
        foreach (char character in rawText)
        {
            if (char.IsControl(character) &&
                character != '\r' &&
                character != '\n' &&
                character != '\t')
            {
                return false;
            }

            if (char.GetUnicodeCategory(character) ==
                System.Globalization.UnicodeCategory.Format)
            {
                return false;
            }
        }

        text = rawText.Trim();

        return true;
    }

    private static bool TryReadTextArray(
        JsonElement root,
        string propertyName,
        out string[] values,
        out string failureReason,
        bool allowEmpty = false,
        bool removeDuplicates = false)
    {
        values = Array.Empty<string>();
        failureReason = "";

        if (!root.TryGetProperty(propertyName, out var array))
        {
            failureReason = "MissingArray";
            return false;
        }

        if (array.ValueKind != JsonValueKind.Array)
        {
            failureReason = "InvalidArrayType";
            return false;
        }

        if (!allowEmpty && array.GetArrayLength() == 0)
        {
            failureReason = "EmptyArray";
            return false;
        }

        if (array.GetArrayLength() > MaxListItems)
        {
            failureReason = "TooManyItems";
            return false;
        }

        var items = new List<string>();

        var uniqueItems = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                failureReason = "InvalidItemType";
                return false;
            }

            string rawText = item.GetString() ?? "";

            if (string.IsNullOrWhiteSpace(rawText))
            {
                failureReason = "EmptyItem";
                return false;
            }

            if (rawText.Length > MaxListItemLength)
            {
                failureReason = "ItemTooLong";
                return false;
            }

            if (!KoreanPattern.IsMatch(rawText))
            {
                failureReason = "MissingKoreanText";
                return false;
            }

            if (!TryReadTextValue(
                    item,
                    MaxListItemLength,
                    out var text))
            {
                failureReason = "InvalidText";
                return false;
            }

            // 대응 방안에 한해서 동일한 중복 문장은 첫 항목만 유지
            if (!uniqueItems.Add(text))
            {
                if (removeDuplicates)
                    continue;

                failureReason = "DuplicateItem";
                return false;
            }

            items.Add(text);
        }

        values = items.ToArray();
        return true;
    }
    private static AiResponseValidationResult Failure(
        string errorCode,
        string errorMessage,
        int expectedEvidenceCount = 0,
        int validatedEvidenceCount = 0)
    {
        // 검증 실패 시 부분적으로 검증된 데이터도 반환하지 않음
        return new AiResponseValidationResult
        {
            IsValid = false,

            ErrorCode = errorCode,

            ErrorMessage = errorMessage,

            ExpectedEvidenceCount =
                expectedEvidenceCount,

            ValidatedEvidenceCount =
                validatedEvidenceCount,

            Content = null
        };
    }
}
