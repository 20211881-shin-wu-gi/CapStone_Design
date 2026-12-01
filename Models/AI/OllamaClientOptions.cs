namespace MSIRiskAnalyzer;

public sealed class OllamaClientOptions
{
    // 로컬에서 사용하는 기본 모델
    public string Model { get; init; } = "qwen3:4b";

    // 최대 API 요청 대기 시간
    public int TimeoutSeconds { get; init; } = 300;

    // 모델 컨텍스트 크기
    public int ContextSize { get; init; } = 8192;

    // 최대 생성 토큰 수
    public int MaxOutputTokens { get; init; } = 2048;

    // 출력의 무작위성 제한
    public double Temperature { get; init; } = 0;

    // 실험 재현성을 위한 시드
    public int Seed { get; init; } = 42;

    // 모델 메모리 유지 시간
    public string KeepAlive { get; init; } = "5m";
}
