namespace MSIRiskAnalyzer;

// 기존 위험 판정과 독립적인 AI 서비스 실행 상태
public enum AiAnalysisServiceStatus
{
    NotStarted = 0,

    Completed,

    InvalidInput,

    PromptBuildFailed,

    ConnectionFailed,

    Timeout,

    Cancelled,

    GenerationFailed,

    ResponseValidationFailed,

    UnexpectedError
}
