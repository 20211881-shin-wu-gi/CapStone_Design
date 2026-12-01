using System.Text;

namespace MSIRiskAnalyzer;

// AI 설명을 기존 위험 판정과 분리하여 보고서에 표시
public static class AiReportFormatter
{
    public const string FormatterVersion = "1.1.0";

    // 확보되지 않은 정보는 기본값과 구분하여 표시
    private static string Available(string value)
    {
        return string.IsNullOrWhiteSpace(value)
            ? "N/A"
            : value;
    }

    public static string Format(
        IntegratedRiskAnalysisResult? source,
        AiAnalysisServiceResult? result)
    {
        var output = new StringBuilder();

        output.AppendLine();
        output.AppendLine(
            "========== AI ADVISORY ANALYSIS ==========");

        output.AppendLine(
            "AI 설명은 기존 규칙 기반 위험 판정을 대체하지 않습니다.");

        output.AppendLine(
            $"Report Formatter Version: {FormatterVersion}");

        output.AppendLine("Advisory Only: True");

        output.AppendLine("Risk Verdict Changed: False");
        output.AppendLine("Semantic Accuracy Verified: False");

        if (source is null)
        {
            output.AppendLine("AI Status: Unavailable");
            output.AppendLine("통합 위험 판정 결과가 없습니다.");
            return output.ToString();
        }

        output.AppendLine($"Integrated Risk: {source.Risk}");

        if (result is null)
        {
            output.AppendLine("AI Status: NotStarted");
            output.AppendLine("Generation Attempted: False");
            output.AppendLine("Response Validation Attempted: False");
            output.AppendLine("Response Structure Validated: N/A");
            output.AppendLine("Evidence Reference Validation: N/A");
            output.AppendLine("Elapsed Seconds: N/A");
            output.AppendLine("Advisory Content Available: False");
            output.AppendLine("AI 보조 분석을 실행하지 않았습니다.");
            return output.ToString();
        }

        // 현재 통합 분석과 AI 결과의 식별자 비교
        if (!Guid.TryParse(
                source.AnalysisId.ToString(), out var sourceId) ||
            !Guid.TryParse(
                result.AnalysisId, out var resultId) ||
            sourceId != resultId)
        {
            output.AppendLine("AI Status: AnalysisMismatch");
            output.AppendLine("Advisory Content Available: False");
            output.AppendLine(
                "현재 분석과 연결되지 않은 AI 결과는 제외했습니다.");

            return output.ToString();
        }

        output.AppendLine($"AI Status: {result.Status}");
        output.AppendLine($"Analysis ID: {result.AnalysisId}");

        output.AppendLine();
        output.AppendLine("[AI Execution Metadata]");

        output.AppendLine(
            $"Service Version: {Available(result.ServiceVersion)}");

        output.AppendLine(
            $"Model: {Available(result.Model)}");

        output.AppendLine(
            $"Prompt Version: {Available(result.PromptVersion)}");

        output.AppendLine(
            $"Selection Policy Version: {Available(result.SelectionPolicyVersion)}");

        output.AppendLine(
            $"Output Safety Filter Version: {Available(result.OutputSafetyFilterVersion)}");

        output.AppendLine(
            $"Generation Attempted: {result.GenerationAttempted}");

        output.AppendLine(
            $"Generation Succeeded: {result.GenerationSucceeded}");

        output.AppendLine(
            $"Timing Metadata Available: {result.TimingMetadataAvailable}");

        if (result.TimingMetadataAvailable)
        {
            output.AppendLine(
                $"Elapsed Seconds: {result.ElapsedSeconds:F2}");
        }
        else
        {
            output.AppendLine("Elapsed Seconds: N/A");
        }

        // 모델 응답이 확보된 경우에만 생성 성능 표시
        if (result.GenerationSucceeded)
        {
            output.AppendLine(
                $"Generation Elapsed Seconds: {result.GenerationElapsedSeconds:F2}");

            output.AppendLine(
                $"Prompt Token Count: {result.PromptTokenCount}");

            output.AppendLine(
                $"Output Token Count: {result.OutputTokenCount}");

            output.AppendLine(
                $"Tokens Per Second: {result.TokensPerSecond:F2}");
        }

        output.AppendLine();
        output.AppendLine("[AI Input Scope]");

        output.AppendLine(
            $"Input Metadata Available: {result.InputMetadataAvailable}");

        if (result.InputMetadataAvailable)
        {
            output.AppendLine(
                $"Input JSON Bytes: {result.InputJsonBytes}");

            output.AppendLine(
                $"Included Actions: {result.IncludedActionCount}");

            output.AppendLine(
                $"Omitted Actions: {result.OmittedActionCount}");

            output.AppendLine(
                $"Included Evidence: {result.IncludedEvidenceCount}");

            output.AppendLine(
                $"Omitted Evidence: {result.OmittedEvidenceCount}");

            output.AppendLine(
                $"Input Truncated: {result.InputTruncated}");

            output.AppendLine(
                $"Selection Limit Reached: {result.SelectionLimitReached}");
        }
        else
        {
            output.AppendLine("Input Scope: N/A");
        }

        output.AppendLine();
        output.AppendLine("[AI Response Validation]");

        output.AppendLine(
            $"Response Validation Attempted: {result.ResponseValidationAttempted}");

        if (result.ResponseValidationAttempted)
        {
            output.AppendLine(
                $"Response Structure Validated: {result.ResponseStructureValidated}");

            output.AppendLine(
                $"Expected Evidence Count: {result.ExpectedEvidenceCount}");

            output.AppendLine(
                $"Validated Evidence Count: {result.ValidatedEvidenceCount}");

            output.AppendLine(
                $"Evidence Reference Validation: " +
                $"{result.ValidatedEvidenceCount}/{result.ExpectedEvidenceCount}");
        }
        else
        {
            output.AppendLine("Response Structure Validated: N/A");
            output.AppendLine("Evidence Reference Validation: N/A");
        }

        output.AppendLine(
            $"Advisory Content Available: {result.Success}");

        // 서비스에서 제공한 제한된 오류 정보만 출력
        if (!result.Success)
        {
            output.AppendLine();
            output.AppendLine("[AI Failure Information]");

            output.AppendLine(
                $"Error Code: {Available(result.ErrorCode)}");

            output.AppendLine(
                $"Error Message: {Available(result.ErrorMessage)}");
        }

        // 실패 또는 취소된 응답의 생성 내용은 사용하지 않음
        if (!result.Success || result.Content is null)
        {
            output.AppendLine(
                "사용 가능한 AI 보조 설명이 없습니다.");

            return output.ToString();
        }

        var content = result.Content;

        output.AppendLine();
        output.AppendLine("[AI Content Provenance]");

        // 증거 설명은 구조화된 생성 출처를 기준으로 집계
        int ruleEvidence = content.EvidenceExplanations.Count(
            item => item.IsRuleProtected);

        int llmEvidence = content.EvidenceExplanations.Count(
            item => string.Equals(
                item.ExplanationSource,
                "LLM",
                StringComparison.Ordinal));

        int otherEvidence =
            content.EvidenceExplanations.Count -
            ruleEvidence - llmEvidence;

        // 대응 방안은 최종 포매터의 출처 표시를 기준으로 집계
        int ruleRecommendations = content.Recommendations.Count(
            item => item.StartsWith(
                "[규칙 기반 추가 검증]",
                StringComparison.Ordinal));

        int llmRecommendations = content.Recommendations.Count(
            item => item.StartsWith(
                "[LLM 보조 제안 - 의미 정확성 미검증]",
                StringComparison.Ordinal));

        int otherRecommendations =
            content.Recommendations.Count -
            ruleRecommendations - llmRecommendations;

        output.AppendLine(
            $"Rule-Based Evidence Explanations: {ruleEvidence}");

        output.AppendLine(
            $"LLM Evidence Explanations: {llmEvidence}");

        output.AppendLine(
            $"Other Evidence Explanations: {otherEvidence}");

        output.AppendLine(
            $"Rule-Based Recommendations: {ruleRecommendations}");

        output.AppendLine(
            $"LLM Recommendations: {llmRecommendations}");

        output.AppendLine(
            $"Other Recommendations: {otherRecommendations}");

        output.AppendLine(
            "Recommendation Provenance Method: Final Output Labels");

        output.AppendLine(
            "생성 출처 집계는 설명의 의미 정확성을 보증하지 않습니다.");

        output.AppendLine();
        output.AppendLine("[AI Summary]");
        output.AppendLine(content.Summary);

        output.AppendLine();
        output.AppendLine("[AI Risk Explanation]");
        output.AppendLine(content.RiskExplanation);

        output.AppendLine();
        output.AppendLine("[AI Evidence Explanations]");

        foreach (var item in content.EvidenceExplanations)
        {
            output.AppendLine(
                $"- {item.Reference} [{item.ExplanationSource}]: {item.Explanation}");
        }

        output.AppendLine();
        output.AppendLine("[AI Recommendations]");

        foreach (var item in content.Recommendations)
            output.AppendLine($"- {item}");

        output.AppendLine();
        output.AppendLine("[AI Limitations]");

        foreach (var item in content.Limitations)
            output.AppendLine($"- {item}");

        output.AppendLine(
            "- 응답 구조 검증은 설명의 사실 정확성을 보증하지 않습니다.");

        output.AppendLine(
            "- 생략된 증거가 위험 또는 증거의 부재를 의미하지 않습니다.");

        return output.ToString();
    }
}
