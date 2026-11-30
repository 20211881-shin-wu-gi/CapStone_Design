namespace MSIRiskAnalyzer;

// CustomAction Source 필드의 참조 유형
public enum CustomActionSourceKind
{
    Unknown,
    None,
    Binary,
    File,
    Directory,
    Property,
    ConcurrentInstall
}

// CustomAction Target 필드의 의미
public enum CustomActionTargetKind
{
    Unknown,
    DllEntryPoint,
    CommandLineArguments,
    CommandLine,
    ScriptFunction,
    InlineScript,
    ErrorMessage,
    DirectoryValue,
    PropertyValue,
    ConcurrentInstallArguments
}

// Source 및 Target 의미 분석 상태
public enum CustomActionTargetAnalysisStatus
{
    NotAnalyzed,
    Analyzed,
    Invalid,
    Unsupported
}

// CustomAction 실행 대상 분석 결과
public sealed class CustomActionTargetInfo
{
    // 원본 CustomAction 정보
    public string ActionName { get; set; } = "";

    public int OriginalType { get; set; }

    public int BaseType { get; set; }

    public CustomActionKind ActionKind { get; set; }

    public string OriginalSource { get; set; } = "";

    public string OriginalTarget { get; set; } = "";

    // Source 의미 분석 결과
    public CustomActionSourceKind SourceKind { get; set; }
        = CustomActionSourceKind.Unknown;

    public string SourceReference { get; set; } = "";

    public bool SourceRequired { get; set; }

    // Target 의미 분석 결과
    public CustomActionTargetKind TargetKind { get; set; }
        = CustomActionTargetKind.Unknown;

    public bool TargetRequired { get; set; }

    public bool IsFormattedTarget { get; set; }

    // 직접 실행 동작에 해당하는지 표시
    public bool IsExecutionAction { get; set; }

    // 분석 상태 및 제한 사항
    public CustomActionTargetAnalysisStatus AnalysisStatus
        { get; set; }
        = CustomActionTargetAnalysisStatus.NotAnalyzed;

    public string AnalysisReason { get; set; } = "";

    public string AnalysisLimitation { get; set; } = "";

    // 실제 실행 여부는 정적 분석만으로 확인하지 않음
    public bool RuntimeExecutionVerified { get; set; }

    // 참조 대상의 실제 존재 여부는 별도 검증 필요
    public bool SourceReferenceVerified { get; set; }

    // 통합 실행 경로 분석 결과
    public CustomActionPathInfo? PathAnalysis
        { get; set; }

    // 실행 파일 및 명령줄 인자 분석 결과
    public CustomActionCommandLineInfo? CommandLineAnalysis
        { get; set; }

    // File Source 참조 분석 결과
    public MsiFileReferenceResult? FileSourceReference
        { get; set; }

    // File Source 기반 예상 실행 리소스 경로
    public string EstimatedSourceFilePath { get; set; } = "";

    public bool SourceFileRuntimeVerificationRequired
        { get; set; } = true;

    // Directory Source 참조 분석 결과
    public MsiDirectoryReferenceResult? DirectorySourceReference
        { get; set; }

    // Type 34의 예상 작업 디렉터리
    public string EstimatedWorkingDirectory { get; set; } = "";

    public bool WorkingDirectoryRuntimeVerificationRequired
        { get; set; } = true;
}
