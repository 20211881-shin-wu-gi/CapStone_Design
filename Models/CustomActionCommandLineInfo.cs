using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 명령줄 인자에 포함된 경로 후보
public sealed class CommandLineResourceInfo
{
    public int ArgumentIndex { get; set; }

    public string ArgumentName { get; set; } = "";

    public string OriginalValue { get; set; } = "";

    public string PathType { get; set; } = "UNKNOWN";

    public string ResourceKind { get; set; } = "PATH CANDIDATE";

    public bool ActualExistenceVerified { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;
}

// CustomAction 실행 파일 및 명령줄 분석 결과
public sealed class CustomActionCommandLineInfo
{
    public string Status { get; set; } = "NOT ANALYZED";

    public string Reason { get; set; } = "";

    public string OriginalTarget { get; set; } = "";

    public string AnalyzedTarget { get; set; } = "";

    public string FormattedStatus { get; set; } = "NOT ANALYZED";

    public string ExecutionResourceKind { get; set; } = "";

    public string ExecutionResourceReference { get; set; } = "";

    public string ExecutablePath { get; set; } = "";

    public string ExecutablePathType { get; set; } = "UNKNOWN";

    public string RawArguments { get; set; } = "";

    public List<string> Arguments { get; set; } = new();

    public int ArgumentCount => Arguments.Count;

    public string EntryPoint { get; set; } = "";

    public string ScriptFunction { get; set; } = "";

    public string EstimatedWorkingDirectory { get; set; } = "";

    public List<CommandLineResourceInfo> ReferencedResources
        { get; set; } = new();

    public bool ContainsSensitiveReference { get; set; }

    public bool RuntimeExecutionVerified { get; set; }

    public bool RuntimePathVerified { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;

    public string AnalysisLimitation { get; set; } =
        "정적 명령줄 분석 결과는 실제 프로세스 실행 경로, " +
        "인자 전달 방식 및 파일 접근 여부를 보장하지 않습니다.";
}
