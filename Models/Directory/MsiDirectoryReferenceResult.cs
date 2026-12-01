namespace MSIRiskAnalyzer;

// Directory 참조 및 예상 경로 분석 결과
public sealed class MsiDirectoryReferenceResult
{
    public string DirectoryKey { get; set; } = "";

    public string Status { get; set; } = "NOT ANALYZED";

    public string Reason { get; set; } = "";

    // Directory 테이블 내부 참조 관계
    public bool ReferenceVerified { get; set; }

    public string HierarchyStatus { get; set; } = "";

    public string HierarchyPath { get; set; } = "";

    public int? HierarchyDepth { get; set; }

    // 정적으로 계산한 예상 경로
    public string EstimatedPath { get; set; } = "";

    // Formatted 문자열 치환용 경로
    public string EstimatedPathWithSeparator { get; set; } = "";

    // 실제 디렉터리 존재 및 런타임 경로 확인 여부
    public bool ActualDirectoryExistenceVerified { get; set; }

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;

    public string AnalysisLimitation { get; set; } =
        "Directory 테이블의 예상 경로는 실제 설치 또는 " +
        "CustomAction 실행 시점의 경로를 보장하지 않습니다.";
}
