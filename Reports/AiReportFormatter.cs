using System.Text;

namespace MSIRiskAnalyzer;

// AI 분석 결과를 핵심 보안 보고서로 간결하게 구성
public static class AiReportFormatter
{
    public const string FormatterVersion = "2.0.0";

    public static string Format(
        IntegratedRiskAnalysisResult? source,
        AiAnalysisServiceResult? result)
    {
        var output = new StringBuilder();

        output.AppendLine("========== AI SECURITY SUMMARY ==========");
        output.AppendLine(
            "AI 설명은 참고 정보이며 기존 규칙 기반 판정을 변경하지 않습니다.");

        output.AppendLine("Advisory Only: True");
        output.AppendLine("Risk Verdict Changed: False");

        if (source is null)
        {
            output.AppendLine("AI Status: Unavailable");
            output.AppendLine("통합 위험 분석 결과가 없습니다.");
            return output.ToString();
        }

        output.AppendLine($"Integrated Risk: {source.Risk}");

        if (result is null)
        {
            output.AppendLine("AI Status: NotStarted");
            output.AppendLine("AI 분석이 실행되지 않았습니다.");
            return output.ToString();
        }

        // 현재 분석과 연결되지 않은 AI 결과는 사용하지 않음
        if (!Guid.TryParse(
                source.AnalysisId.ToString(), out var sourceId) ||
            !Guid.TryParse(
                result.AnalysisId, out var resultId) ||
            sourceId != resultId)
        {
            output.AppendLine("AI Status: AnalysisMismatch");
            output.AppendLine("현재 분석과 연결되지 않은 AI 결과입니다.");
            return output.ToString();
        }

        output.AppendLine($"AI Status: {result.Status}");

        // 응답 구조와 제한적 사실 일치 검증 결과를 구분하여 표시
        output.AppendLine(
            $"Response Structure Validated: {result.ResponseStructureValidated}");

        output.AppendLine(
            $"Fact Consistency Verified: {result.FactConsistencyVerified}");

        output.AppendLine(
            $"Semantic Accuracy Verified: {result.SemanticAccuracyVerified}");

        output.AppendLine(
            $"Semantic Quality Check Attempted: {result.SemanticQualityCheckAttempted}");

        output.AppendLine(
            $"Semantic Quality Passed: {result.SemanticQualityPassed}");

        output.AppendLine("Semantic Quality Warnings:");

        if (result.SemanticQualityWarnings.Count == 0)
        {
            output.AppendLine("- None");
        }
        else
        {
            foreach (string warning in result.SemanticQualityWarnings)
                output.AppendLine($"- {warning}");
        }

        output.AppendLine(
            "Risk Verdict Changed: False");

        // AI 생성 실패 시 실패 상태를 명확하게 표시
        if (!result.Success || result.Content is null)
        {
            output.AppendLine();
            output.AppendLine("[AI 분석 상태]");
            output.AppendLine("사용 가능한 AI 설명이 없습니다.");

            if (!string.IsNullOrWhiteSpace(result.ErrorCode))
                output.AppendLine($"오류 코드: {result.ErrorCode}");

            output.AppendLine(
                "기존 규칙 기반 분석 결과를 기준으로 판단해야 합니다.");

            return output.ToString();
        }

        var content = result.Content;

        output.AppendLine();
        AppendTextSection(output, "핵심 분석 요약", content.Summary);

        AppendTextSection(
            output,
            "위험 분석 설명",
            content.RiskExplanation);

        // 핵심 증거는 최대 3개까지 표시
        output.AppendLine();
        output.AppendLine("[주요 증거]");

        if (content.EvidenceExplanations.Count == 0)
        {
            output.AppendLine("- 등록된 증거 설명이 없습니다.");
        }
        else
        {
            foreach (var item in content.EvidenceExplanations.Take(3))
            {
                output.AppendLine(
                    $"- [{item.Reference}] {item.Explanation}");
            }

            int omitted =
                content.EvidenceExplanations.Count - 3;

            if (omitted > 0)
                output.AppendLine($"- 그 외 {omitted}개 증거는 상세 보고서 참조");
        }

        // 개선 권고는 최대 3개까지 표시
        AppendListSection(
            output,
            "핵심 개선 권고",
            content.Recommendations,
            3);

        // 분석 한계는 최대 3개까지 표시
        AppendListSection(
            output,
            "분석 한계",
            content.Limitations,
            3);

        output.AppendLine();
        output.AppendLine("[최종 안내]");
        output.AppendLine(
            "- AI는 분석 결과의 요약과 설명만 담당합니다.");
        output.AppendLine(
            "- 위험 등급과 검증 상태는 기존 분석 엔진의 결과를 따릅니다.");
        output.AppendLine(
            "- 상세 증거 및 전체 분석 결과는 상세 보고서를 참조하십시오.");

        return output.ToString();
    }

    // 일반 설명 영역 출력
    private static void AppendTextSection(
        StringBuilder output,
        string title,
        string? value)
    {
        output.AppendLine();
        output.AppendLine($"[{title}]");

        output.AppendLine(
            string.IsNullOrWhiteSpace(value)
                ? "등록된 내용이 없습니다."
                : value.Trim());
    }

    // 목록 형태의 핵심 내용 출력
    private static void AppendListSection(
        StringBuilder output,
        string title,
        IReadOnlyList<string> items,
        int maximumItems)
    {
        output.AppendLine();
        output.AppendLine($"[{title}]");

        if (items.Count == 0)
        {
            output.AppendLine("- 등록된 내용이 없습니다.");
            return;
        }

        foreach (var item in items.Take(maximumItems))
            output.AppendLine($"- {item}");

        int omitted = items.Count - maximumItems;

        if (omitted > 0)
            output.AppendLine($"- 그 외 {omitted}개 항목은 상세 보고서 참조");
    }
}

