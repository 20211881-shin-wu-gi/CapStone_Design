namespace MSIRiskAnalyzer;

// MSI Component 테이블의 구성 요소 정보
public sealed class MsiComponentInfo
{
    // ==============================
    // Component 테이블 원본 정보
    // ==============================

    // 구성 요소 고유 식별 키
    public string Component { get; set; } = "";

    // 구성 요소 GUID
    public string ComponentId { get; set; } = "";

    // 설치 대상 디렉터리 참조 키
    public string DirectoryKey { get; set; } = "";

    // 구성 요소 속성 원본 정수값
    public int? Attributes { get; set; }

    // 구성 요소 설치 조건
    public string Condition { get; set; } = "";

    // 구성 요소 기준 리소스 참조 키
    public string KeyPath { get; set; } = "";


    // ==============================
    // Attributes 분석 정보
    // ==============================

    // 구성 요소 속성 분석 상태
    public string AttributesStatus { get; set; } =
        "NOT ANALYZED";

    // 구성 요소 속성 분석 설명
    public string AttributesAnalysisReason { get; set; } = "";

    // 로컬 설치 속성
    public bool IsLocalOnly { get; set; }

    // 원본 위치에서 실행하는 속성
    public bool IsSourceOnly { get; set; }

    // 설치 위치 선택 가능 속성
    public bool IsOptional { get; set; }

    // 레지스트리 기준 리소스 사용 속성
    public bool IsRegistryKeyPath { get; set; }

    // 공유 DLL 참조 횟수 관리 속성
    public bool IsSharedDllRefCount { get; set; }

    // 제품 제거 이후에도 유지하는 속성
    public bool IsPermanent { get; set; }

    // ODBC 데이터 원본 기준 리소스 속성
    public bool IsOdbcDataSource { get; set; }

    // 구성 요소 조건 재평가 속성
    public bool IsTransitive { get; set; }

    // 기존 구성 요소 덮어쓰기 제한 속성
    public bool IsNeverOverwrite { get; set; }

    // 64비트 구성 요소 속성
    public bool Is64Bit { get; set; }

    // 레지스트리 반사 비활성화 속성
    public bool IsDisableRegistryReflection { get; set; }

    // 공유 구성 요소 패치 제거 제한 속성
    public bool IsUninstallOnSupersedence { get; set; }

    // 공유 구성 요소 속성
    public bool IsShared { get; set; }

    // 현재 지원하지 않는 속성 비트
    public int UnknownAttributeBits { get; set; }


    // ==============================
    // KeyPath 분석 정보
    // ==============================

    // 기준 리소스 유형
    public string KeyPathType { get; set; } =
        "NOT ANALYZED";

    // 기준 리소스 분석 설명
    public string KeyPathAnalysisReason { get; set; } = "";

    // FILE KeyPath 참조 검증 상태
    public string KeyPathReferenceStatus { get; set; } =
        "NOT ANALYZED";

    // FILE KeyPath 참조 검증 설명
    public string KeyPathReferenceReason { get; set; } = "";

    // 참조가 확인된 File 식별 키
    public string ReferencedFileKey { get; set; } = "";

    // 참조가 확인된 File의 예상 설치 경로
    public string ReferencedFileEstimatedPath { get; set; } = "";


    // ==============================
    // Directory 연계 정보
    // ==============================

    // 디렉터리 참조 분석 상태
    public string DirectoryReferenceStatus { get; set; } =
        "NOT ANALYZED";

    // 디렉터리 참조 분석 설명
    public string DirectoryReferenceReason { get; set; } = "";

    // 연결된 디렉터리 계층 구조
    public string DirectoryHierarchyPath { get; set; } = "";

    // 연결된 디렉터리 계층 깊이
    public int? DirectoryHierarchyDepth { get; set; }

    // 예상 설치 디렉터리 분석 상태
    public string TargetPathStatus { get; set; } =
        "NOT ANALYZED";

    // 예상 설치 디렉터리 경로
    public string EstimatedTargetPath { get; set; } = "";

    // 예상 설치 경로 분석 설명
    public string TargetPathAnalysisReason { get; set; } = "";

    // 실제 설치 시점의 경로 확인 필요 여부
    public bool RuntimePathVerificationRequired { get; set; } =
        true;
}
