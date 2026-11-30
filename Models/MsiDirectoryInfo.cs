namespace MSIRiskAnalyzer;

// MSI Directory 테이블의 디렉터리 정보
public sealed class MsiDirectoryInfo
{
    // 디렉터리 고유 식별 키
    public string Directory { get; set; } = "";

    // 상위 디렉터리 식별 키
    public string ParentDirectory { get; set; } = "";

    // MSI에 정의된 원본 디렉터리 이름
    public string DefaultDir { get; set; } = "";

    // 설치 대상 디렉터리의 짧은 이름
    public string TargetShortName { get; set; } = "";

    // 설치 대상 디렉터리의 긴 이름
    public string TargetLongName { get; set; } = "";

    // 설치 원본 디렉터리의 짧은 이름
    public string SourceShortName { get; set; } = "";

    // 설치 원본 디렉터리의 긴 이름
    public string SourceLongName { get; set; } = "";

    // 설치 대상 디렉터리의 우선 해석 이름
    public string TargetName =>
        string.IsNullOrEmpty(TargetLongName)
            ? TargetShortName
            : TargetLongName;

    // 설치 원본 디렉터리의 우선 해석 이름
    public string SourceName =>
        string.IsNullOrEmpty(SourceLongName)
            ? SourceShortName
            : SourceLongName;

    // 설치 대상이 상위 디렉터리와 동일한지 확인
    public bool IsTargetParentDirectory =>
        TargetName == ".";

    // 설치 원본이 상위 디렉터리와 동일한지 확인
    public bool IsSourceParentDirectory =>
        SourceName == ".";

    // DefaultDir 형식 해석 성공 여부
    public bool IsDefaultDirValid { get; set; }

    // DefaultDir 형식 해석 결과 설명
    public string DefaultDirAnalysisReason { get; set; } = "";

    // 디렉터리 계층 구조 해석 상태
    public string HierarchyStatus { get; set; } =
        "NOT ANALYZED";

    // 루트부터 현재 디렉터리까지의 계층 관계
    public string HierarchyPath { get; set; } = "";

    // 루트 디렉터리를 기준으로 한 계층 깊이
    public int? HierarchyDepth { get; set; }

    // 계층 구조 분석 결과 설명
    public string HierarchyAnalysisReason { get; set; } = "";

    // 설치 대상 경로 해석 상태
    public string TargetPathStatus { get; set; } =
        "NOT ANALYZED";

    // 현재 Windows 환경을 기준으로 추정한 설치 경로
    public string EstimatedTargetPath { get; set; } = "";

    // 설치 경로 해석 결과 설명
    public string TargetPathAnalysisReason { get; set; } = "";

    // 실제 설치 시점의 경로 확인 필요 여부
    public bool RuntimePathVerificationRequired { get; set; } = true;
}