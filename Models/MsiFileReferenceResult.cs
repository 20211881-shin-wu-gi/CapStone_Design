namespace MSIRiskAnalyzer;

// File 및 Component 경로 참조 분석 결과
public sealed class MsiFileReferenceResult
{
    public string ReferenceKey { get; set; } = "";

    public string ReferenceKind { get; set; } = "";

    public string Status { get; set; } = "NOT ANALYZED";

    public string Reason { get; set; } = "";

    // MSI 테이블 내부 참조 존재 여부
    public bool ReferenceVerified { get; set; }

    public string FileKey { get; set; } = "";

    public string ComponentKey { get; set; } = "";

    public string DirectoryKey { get; set; } = "";

    public string ComponentReferenceStatus
        { get; set; } = "NOT ANALYZED";

    public string DirectoryReferenceStatus
        { get; set; } = "NOT ANALYZED";

    // 기존 분석 모듈에서 계산한 예상 경로
    public string EstimatedPath { get; set; } = "";

    // Formatted 문자열 치환에 사용하는 값
    public string FormattedValue { get; set; } = "";

    public bool ShortPathRequested { get; set; }

    // 실제 리소스 확인 여부
    public bool ActualResourceExistenceVerified { get; set; }

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeVerificationRequired
        { get; set; } = true;

    public string AnalysisLimitation { get; set; } =
        "정적 참조 분석은 실제 설치 상태, 실행 경로 및 " +
        "리소스 존재 여부를 보장하지 않습니다.";
}
