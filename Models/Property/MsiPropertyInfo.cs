namespace MSIRiskAnalyzer;

// MSI Property 이름 유형
public enum MsiPropertyKind
{
    Unknown,
    Public,
    Private
}

// MSI Property 정적 분석 결과
public sealed class MsiPropertyInfo
{
    // MSI 테이블에 저장된 원본 정보
    public string Property { get; set; } = "";

    public string Value { get; set; } = "";

    // Property 식별자 유형
    public MsiPropertyKind Kind { get; set; }
        = MsiPropertyKind.Unknown;

    public bool IsIdentifierValid { get; set; }

    public bool HasStaticValue { get; set; }

    // MSI 보안 관련 선언 정보
    public bool IsListedInSecureCustomProperties { get; set; }

    public bool IsListedInMsiHiddenProperties { get; set; }

    // 분석 상태 및 근거
    public string AnalysisStatus { get; set; }
        = "NOT ANALYZED";

    public string AnalysisReason { get; set; } = "";

    // 정적 값과 실제 설치 시점의 값을 구분
    public string ValueSource { get; set; }
        = "MSI PROPERTY TABLE";

    public bool RuntimeValueVerificationRequired { get; set; }
        = true;

    public bool RuntimeValueVerified { get; set; }

    public string AnalysisLimitation { get; set; } =
        "Property 테이블의 정적 값은 실제 설치 시점의 " +
        "Property 값을 보장하지 않습니다.";
}
