namespace MSIRiskAnalyzer;

// MSI File 테이블의 파일 정보
public sealed class MsiFileInfo
{
    // ==============================
    // File 테이블 원본 정보
    // ==============================

    // 파일 고유 식별 키
    public string File { get; set; } = "";

    // 소속 Component 참조 키
    public string ComponentKey { get; set; } = "";

    // 원본 파일명 문자열
    public string FileName { get; set; } = "";

    // 파일 크기(Byte)
    public int? FileSize { get; set; }

    // 파일 버전 또는 관련 파일 참조
    public string Version { get; set; } = "";

    // 파일 언어 정보
    public string Language { get; set; } = "";

    // 파일 속성 원본 정수값
    public int? Attributes { get; set; }

    // MSI 파일 시퀀스 번호
    public int? Sequence { get; set; }


    // ==============================
    // FileName 분석 정보
    // ==============================

    // 짧은 파일명
    public string ShortFileName { get; set; } = "";

    // 긴 파일명
    public string LongFileName { get; set; } = "";

    // 예상 설치 파일명
    public string TargetFileName =>
        string.IsNullOrEmpty(LongFileName)
            ? ShortFileName
            : LongFileName;

    // 파일명 형식 분석 상태
    public string FileNameStatus { get; set; } =
        "NOT ANALYZED";

    // 파일명 분석 설명
    public string FileNameAnalysisReason { get; set; } = "";


    // ==============================
    // Attributes 분석 정보
    // ==============================

    // 파일 속성 분석 상태
    public string AttributesStatus { get; set; } =
        "NOT ANALYZED";

    // 파일 속성 분석 설명
    public string AttributesAnalysisReason { get; set; } = "";

    // 읽기 전용 파일 속성
    public bool IsReadOnly { get; set; }

    // 숨김 파일 속성
    public bool IsHidden { get; set; }

    // 시스템 파일 속성
    public bool IsSystem { get; set; }

    // 설치 파일의 필수 속성
    public bool IsVital { get; set; }

    // 파일 체크섬 검증 속성
    public bool IsChecksum { get; set; }

    // 패치 추가 파일 속성
    public bool IsPatchAdded { get; set; }

    // 비압축 파일 속성
    public bool IsNoncompressed { get; set; }

    // 압축 파일 속성
    public bool IsCompressed { get; set; }

    // 현재 지원하지 않는 속성 비트
    public int UnknownAttributeBits { get; set; }


    // ==============================
    // Component 연계 정보
    // ==============================

    // Component 참조 분석 상태
    public string ComponentReferenceStatus { get; set; } =
        "NOT ANALYZED";

    // Component 참조 분석 설명
    public string ComponentReferenceReason { get; set; } = "";

    // 연결된 Component GUID
    public string ComponentId { get; set; } = "";

    // 연결된 Directory 참조 키
    public string DirectoryKey { get; set; } = "";

    // 연결된 Directory 참조 분석 상태
    public string DirectoryReferenceStatus { get; set; } =
        "NOT ANALYZED";

    // 연결된 Directory 계층 구조
    public string DirectoryHierarchyPath { get; set; } = "";

    // 연결된 Directory 계층 깊이
    public int? DirectoryHierarchyDepth { get; set; }

    // Component의 기준 파일 여부 분석 상태
    public string KeyPathRelationshipStatus { get; set; } =
        "NOT ANALYZED";

    // 기준 파일 관계 분석 설명
    public string KeyPathRelationshipReason { get; set; } = "";


    // ==============================
    // 예상 설치 경로 분석 정보
    // ==============================

    // 예상 설치 디렉터리 분석 상태
    public string TargetDirectoryStatus { get; set; } =
        "NOT ANALYZED";

    // 예상 설치 디렉터리 경로
    public string EstimatedTargetDirectory { get; set; } = "";

    // 예상 설치 파일 경로 분석 상태
    public string TargetPathStatus { get; set; } =
        "NOT ANALYZED";

    // 예상 설치 파일 전체 경로
    public string EstimatedTargetPath { get; set; } = "";

    // 예상 설치 파일 경로 분석 설명
    public string TargetPathAnalysisReason { get; set; } = "";

    // 실제 설치 시점의 경로 확인 필요 여부
    public bool RuntimePathVerificationRequired { get; set; } =
        true;
}
