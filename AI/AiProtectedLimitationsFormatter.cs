namespace MSIRiskAnalyzer;

// 구조화된 분석 정보에서 분석 한계를 직접 생성
public static class AiProtectedLimitationsFormatter
{
    public const string FormatterVersion = "1.0.0";

    public static IReadOnlyList<string> Build(
        AiAnalysisInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var limitations = new List<string>();

        // AI 입력 범위와 원본 분석 범위를 구분
        limitations.Add(
            "[규칙 기반 보호] AI 입력 범위: " +
            $"CustomAction 포함 {input.IncludedActionCount}개, " +
            $"생략 {input.OmittedActionCount}개. " +
            $"증거 포함 {input.IncludedEvidenceCount}개, " +
            $"생략 {input.OmittedEvidenceCount}개. " +
            "생략된 정보의 내용을 추정하지 않습니다.");

        // 원본 분석 및 AI 입력 제한 상태 표시
        limitations.Add(
            "[규칙 기반 보호] " +
            $"CustomAction 목록 완전성: " +
            $"{input.ActionInventoryComplete}. " +
            $"전체 CustomAction 분석 여부: " +
            $"{input.AllActionsAnalyzed}. " +
            $"원본 Action 제한: " +
            $"{input.SourceActionLimitReached}. " +
            $"원본 증거 제한: " +
            $"{input.SourceEvidenceLimitReached}. " +
            $"AI 입력 선별 제한: " +
            $"{input.SelectionLimitReached}.");

        // 기존 엔진의 검증 상태를 그대로 표시
        string escalation =
            input.UnauthorizedPrivilegeEscalationVerified
                ? "검증됨" : "미검증";

        string session =
            input.ExecutionSessionVerified
                ? "검증됨" : "미검증";

        string authenticity =
            input.EvidenceAuthenticityVerified
                ? "검증됨" : "미검증";

        string execution =
            input.PackageExecuted
                ? "실행됨" : "실행하지 않음";

        limitations.Add(
            "[규칙 기반 보호] " +
            $"비인가 권한상승: {escalation}. " +
            $"실행 세션 연관성: {session}. " +
            $"증거 진위: {authenticity}. " +
            $"현재 분석의 패키지 실행: {execution}. " +
            "미검증 상태는 해당 사실의 부재를 의미하지 않습니다.");

        return Array.AsReadOnly(limitations.ToArray());
    }
}
