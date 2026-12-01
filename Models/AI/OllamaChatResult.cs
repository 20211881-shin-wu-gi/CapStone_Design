namespace MSIRiskAnalyzer;

public sealed class OllamaChatResult
{
    // API 통신 및 응답 수신 성공 여부
    // 분석 내용의 정확성을 보장하지 않음
    public bool Success { get; init; }

    public string Model { get; init; } = "";

    // 모델이 생성한 원본 JSON 문자열
    // 별도의 응답 검증 전에는 보고서에 사용하지 않음
    public string Content { get; init; } = "";

    public string ErrorCode { get; init; } = "";

    public string ErrorMessage { get; init; } = "";

    public string DoneReason { get; init; } = "";

    public double ElapsedSeconds { get; init; }

    public int PromptTokenCount { get; init; }

    public int OutputTokenCount { get; init; }

    public double TokensPerSecond { get; init; }

    // 통신 성공과 의미 정확성 검증을 명확히 분리
    public bool SemanticAccuracyVerified => false;

    public bool RiskVerdictChanged => false;
}
