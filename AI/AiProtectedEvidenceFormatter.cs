namespace MSIRiskAnalyzer;

// 중요한 증거의 설명을 구조화된 판정 정보로 보호
public static class AiProtectedEvidenceFormatter
{
    public const string FormatterVersion = "1.5.0";

    // 보호 대상 증거의 설명 생성
    private static string? BuildProtectedExplanation(
        AiEvidenceInput evidence)
    {
        string kind = evidence.Kind.ToString();
        string status = evidence.Status.ToString();

        string? explanation = null;

        // 접근 제한 상태를 가장 우선하여 처리
        if (status == "AccessRestricted")
        {
            explanation = kind switch
            {
                "HistoricalExecution" =>
                    "과거 실행 증거에 대한 접근이 제한되어 " +
                    "기록의 존재 여부와 내용을 확인할 수 없습니다.",

                "EffectiveWriteAccess" =>
                    "현재 검사 사용자의 쓰기 접근 확인이 " +
                    "제한된 상태이며 쓰기 권한의 허용 여부를 " +
                    "확정할 수 없습니다.",

                _ =>
                    "증거에 대한 접근이 제한되어 " +
                    "해당 증거의 세부 내용을 확인할 수 없습니다."
            };
        }
        else if (kind == "ElevatedExecutionCandidate")
        {
            // 증거 종류만으로 실제 실행을 단정하지 않음
            explanation =
                $"고권한 실행 후보에 관한 증거입니다. " +
                $"증거 상태는 {status}이며, " +
                "이 증거만으로 실제 고권한 실행 여부를 " +
                "확정할 수 없습니다.";
        }

        // 미충족 조건의 원인을 LLM이 임의로 추정하지 않도록 보호
        if (!evidence.ConditionSatisfied)
        {
            string conditionText =
                $"증거 종류: {kind}, 출처: {evidence.Source}, " +
                $"상태: {status}. " +
                (evidence.IsRequired
                    ? "필수 증거 조건이 충족되지 않은 상태입니다. "
                    : "해당 증거 조건이 충족되지 않은 상태입니다. ") +
                "구체적인 미충족 원인은 원본 분석 결과에서 " +
                "확인해야 하며, 이 상태만으로 실제 실행 실패나 " +
                "기록의 부재를 단정할 수 없습니다.";

            explanation = explanation is null
                ? conditionText
                : explanation + " " + conditionText;
        }

        // 다른 보호 조건이 없어도 증거 충돌을 명시
        if (evidence.HasConflict && explanation is null)
        {
            explanation =
                $"증거 종류: {kind}, 출처: {evidence.Source}, " +
                $"상태: {status}. " +
                "현재 증거만으로 확정적인 결론을 내리지 않습니다.";
        }

        // 추정 경로를 실제 접근 경로와 구분
        if (evidence.IsEstimatedPath)
        {
            const string estimatedText =
                "해당 경로는 추정된 경로이며 실제 접근 여부를 " +
                "확정할 수 없습니다.";

            explanation = explanation is null
                ? estimatedText
                : explanation + " " + estimatedText;
        }

        // 증거 충돌 상태를 누락하지 않음
        if (explanation is not null && evidence.HasConflict)
        {
            explanation +=
                " 증거 간 충돌이 있어 추가 확인이 필요합니다.";
        }

        return explanation;
    }

    public static AiReportContent Apply(
        AiAnalysisInput input,
        AiReportContent content)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(content);

        // 실제 AI 입력에 포함된 증거만 사용
        var evidenceMap = input.Actions
            .SelectMany(action => action.Evidence)
            .ToDictionary(
                evidence => evidence.EvidenceReference,
                StringComparer.Ordinal);

        // 증거 개수 불일치 시 보호 처리 중단
        if (evidenceMap.Count !=
            content.EvidenceExplanations.Count)
        {
            throw new InvalidOperationException(
                "보호 대상 증거 개수가 일치하지 않습니다.");
        }

        var seen = new HashSet<string>(
            StringComparer.Ordinal);

        var explanations =
            new List<AiEvidenceExplanation>();

        foreach (var item in content.EvidenceExplanations)
        {
            // 기존 증거 식별자의 무결성 재확인
            if (!seen.Add(item.Reference) ||
                !evidenceMap.TryGetValue(
                    item.Reference,
                    out var evidence))
            {
                throw new InvalidOperationException(
                    "보호 대상 증거 식별자가 일치하지 않습니다.");
            }

            string? protectedText =
                BuildProtectedExplanation(evidence);

            if (protectedText is not null)
            {
                // 보호 대상의 LLM 원본 설명은 보고서에 사용하지 않음
                explanations.Add(
                    new AiEvidenceExplanation
                    {
                        Reference = item.Reference,
                        Explanation =
                            "[규칙 기반 보호] " + protectedText,
                        ExplanationSource = "RuleBased"
                    });
            }
            else
            {
                // 일반 증거의 LLM 설명에도 데이터 일관성 및 출력 안전성 검사 적용
                explanations.Add(
                    new AiEvidenceExplanation
                    {
                        Reference = item.Reference,
                        Explanation = AiOutputSafetyFilter.Protect(AiDataConsistencyValidator.Protect(input, item.Explanation)),
                        ExplanationSource = "LLM"
                    });
            }
        }

        // 원본 AI 응답을 수정하지 않고 새 보고서 객체 생성
        return new AiReportContent
        {
            Summary = AiProtectedSummaryRiskFormatter.BuildSummary(input, content.Summary),

            RiskExplanation = AiProtectedSummaryRiskFormatter.BuildRiskExplanation(input, content.RiskExplanation),

            EvidenceExplanations =
                Array.AsReadOnly(explanations.ToArray()),

            Recommendations =
                AiProtectedRecommendationFormatter.Build(
                    input, content.Recommendations),

            Limitations =
                AiProtectedLimitationsFormatter.Build(input)
        };
    }
}
