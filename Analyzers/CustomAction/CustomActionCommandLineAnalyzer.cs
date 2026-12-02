using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace MSIRiskAnalyzer;

// CustomAction 실행 파일 및 명령줄 인자 정적 분석기
public static class CustomActionCommandLineAnalyzer
{
    public static CustomActionCommandLineInfo Analyze(
        CustomActionTargetInfo action,
        MsiFormattedStringResult? formattedTarget = null,
        MsiFormattedStringResult? propertySource = null)
    {
        ArgumentNullException.ThrowIfNull(action);

        var result = new CustomActionCommandLineInfo
        {
            OriginalTarget = action.OriginalTarget,
            ExecutionResourceReference = action.SourceReference,
            EstimatedWorkingDirectory =
                action.EstimatedWorkingDirectory
        };

        action.CommandLineAnalysis = result;

        // 의미 분석이 완료된 CustomAction만 처리
        if (action.AnalysisStatus !=
            CustomActionTargetAnalysisStatus.Analyzed)
        {
            return SetStatus(
                result,
                "NOT ANALYZED",
                "유효한 CustomAction 의미 분석 결과가 필요합니다.");
        }

        // 직접 실행 동작이 아닌 유형은 제외
        if (!action.IsExecutionAction)
        {
            return SetStatus(
                result,
                "NOT APPLICABLE",
                "명령줄 실행 유형에 해당하지 않습니다.");
        }

        // DLL 및 스크립트는 명령줄로 해석하지 않음
        switch (action.TargetKind)
        {
            case CustomActionTargetKind.DllEntryPoint:

                result.ExecutionResourceKind = "DLL";
                result.EntryPoint = action.OriginalTarget;

                return SetStatus(
                    result,
                    "NOT APPLICABLE",
                    "DLL 진입 함수는 EXE 명령줄 분석 대상이 아닙니다.");

            case CustomActionTargetKind.ScriptFunction:

                result.ExecutionResourceKind = "SCRIPT";
                result.ScriptFunction = action.OriginalTarget;

                return SetStatus(
                    result,
                    "NOT APPLICABLE",
                    "스크립트 함수는 EXE 명령줄 분석 대상이 아닙니다.");

            case CustomActionTargetKind.InlineScript:

                result.ExecutionResourceKind = "INLINE SCRIPT";

                return SetStatus(
                    result,
                    "NOT APPLICABLE",
                    "인라인 스크립트 본문은 명령줄로 해석하지 않습니다.");
        }

        if (action.ActionKind != CustomActionKind.Exe)
        {
            return SetStatus(
                result,
                "UNSUPPORTED",
                "지원하지 않는 실행 유형입니다.");
        }

        // 민감한 Property 참조는 분석 결과에 치환하지 않음
        if (formattedTarget?.ContainsSensitiveReference == true ||
            propertySource?.ContainsSensitiveReference == true)
        {
            result.ContainsSensitiveReference = true;

            return SetStatus(
                result,
                "RUNTIME REQUIRED",
                "민감한 Property 참조의 값은 분석하지 않습니다.");
        }

        // 인자 해석 실패 시에도 실행 리소스 종류 보존
        if (action.BaseType == 34)
        {
            result.ExecutionResourceKind = "DIRECTORY EXE";
        }

        // Type 50 실행 리소스와 명령줄 인자를 독립적으로 분석
        if (action.BaseType == 50)
        {
            result.ExecutionResourceKind = "PROPERTY EXE";

            if (propertySource != null &&
                string.Equals(
                    propertySource.OriginalValue,
                    "[" + action.SourceReference + "]",
                    StringComparison.Ordinal) &&
                propertySource.Status == "ESTIMATED" &&
                propertySource.UnresolvedReferences == 0 &&
                !propertySource.ContainsSensitiveReference &&
                propertySource.References.Count == 1 &&
                propertySource.References[0].Kind ==
                    MsiFormattedReferenceKind.Property)
            {
                result.ExecutablePath =
                    propertySource.ResolvedValue;

                result.ExecutablePathType =
                    ClassifyPath(result.ExecutablePath);
            }
        }

        // Target의 Formatted 해석 결과 확인
        string target = action.OriginalTarget;

        if (formattedTarget != null)
        {
            if (!string.Equals(
                formattedTarget.OriginalValue,
                action.OriginalTarget,
                StringComparison.Ordinal))
            {
                return SetStatus(
                    result,
                    "INVALID",
                    "Formatted 분석 결과와 원본 Target이 일치하지 않습니다.");
            }

            result.FormattedStatus = formattedTarget.Status;

            if (formattedTarget.Status != "LITERAL" &&
                formattedTarget.Status != "ESTIMATED")
            {
                return SetStatus(
                    result,
                    formattedTarget.Status == "INVALID"
                        ? "INVALID"
                        : "RUNTIME REQUIRED",
                    "완전한 Target 문자열 해석 결과가 필요합니다. " +
                    "명령줄 인자의 경로 후보 수집도 보류되었습니다. " +
                    "실제 실행 경로 및 참조 파일은 별도 증거를 통해 확인해야 합니다.");
            }

            target = formattedTarget.ResolvedValue;
        }
        else
        {
            // Formatted 분석 결과 없이 참조 표현식을 임의 처리하지 않음
            if (target.Contains('[') ||
                target.Contains(']') ||
                target.Contains('{') ||
                target.Contains('}'))
            {
                return SetStatus(
                    result,
                    "RUNTIME REQUIRED",
                    "Formatted 문자열 분석 결과가 필요합니다.");
            }

            result.FormattedStatus = "LITERAL";
        }

        // 제어문자가 포함된 명령줄은 처리하지 않음
        foreach (char character in target)
        {
            if (char.IsControl(character) && character != '\t')
            {
                return SetStatus(
                    result,
                    "INVALID",
                    "명령줄에 지원하지 않는 제어문자가 존재합니다.");
            }
        }

        result.AnalyzedTarget = target;

        bool resourceRequiresRuntime = false;

        // Base Type별 실행 리소스 구분
        switch (action.BaseType)
        {
            case 2:

                // Binary 테이블 내부 EXE의 실제 추출 경로는 미확정
                result.ExecutionResourceKind = "BINARY EXE";
                result.ExecutablePathType = "EMBEDDED RESOURCE";
                result.RawArguments = target;

                resourceRequiresRuntime = true;
                break;

            case 18:

                result.ExecutionResourceKind = "FILE EXE";
                result.ExecutablePath = action.EstimatedSourceFilePath;
                result.ExecutablePathType =
                    ClassifyPath(result.ExecutablePath);

                result.RawArguments = target;

                resourceRequiresRuntime =
                    result.ExecutablePathType != "ABSOLUTE";

                break;

            case 34:

                result.ExecutionResourceKind = "DIRECTORY EXE";

                // Target의 첫 실행 파일과 나머지 인자 분리
                if (!TrySplitExecutable(
                    target,
                    out string executable,
                    out string arguments))
                {
                    // 비인용 절대 경로에서 의도된 EXE 후보만 추출
                    // 실제 실행 대상 및 검색 순서는 확정하지 않음
                    var candidate =
                        System.Text.RegularExpressions.Regex.Match(
                            target.TrimStart(),
                            @"\A([A-Za-z]:\\[^""\r\n]*?\.exe)(?=\s|$)",
                            System.Text.RegularExpressions.RegexOptions.IgnoreCase |
                            System.Text.RegularExpressions.RegexOptions.CultureInvariant);

                    if (candidate.Success)
                    {
                        string candidatePath =
                            candidate.Groups[1].Value;

                        if (ClassifyPath(candidatePath) == "ABSOLUTE")
                        {
                            result.ExecutablePath = candidatePath;

                            result.ExecutablePathType =
                                "UNQUOTED ABSOLUTE CANDIDATE";

                            return SetStatus(
                                result,
                                "RUNTIME REQUIRED",
                                "비인용 실행 파일 경로 후보를 확보했으나 " +
                                "실제 실행 대상은 런타임 확인이 필요합니다.");
                        }
                    }

                    return SetStatus(
                        result,
                        "RUNTIME REQUIRED",
                        "실행 파일과 인자의 경계를 안전하게 구분할 수 없습니다.");
                }

                result.ExecutablePath = executable;
                result.ExecutablePathType = ClassifyPath(executable);
                result.RawArguments = arguments;

                // Directory Source를 기준으로 상대 경로 후보 구성
                // 실제 실행 파일의 검색 순서나 존재 여부는 확정하지 않음
                if ((result.ExecutablePathType == "RELATIVE" ||
                     result.ExecutablePathType == "NAME ONLY") &&
                    ClassifyPath(result.EstimatedWorkingDirectory)
                        == "ABSOLUTE" &&
                    !result.EstimatedWorkingDirectory.StartsWith(
                        @"\\", StringComparison.Ordinal) &&
                    executable.EndsWith(
                        ".exe", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        string candidate = Path.GetFullPath(
                            Path.Combine(
                                result.EstimatedWorkingDirectory,
                                executable));

                        result.ExecutablePath = candidate;

                        // 상대 경로 결합 결과는 실제 실행 경로로 승격하지 않음
                        result.ExecutablePathType =
                            "DIRECTORY RELATIVE CANDIDATE";
                    }
                    catch (ArgumentException)
                    {
                        result.ExecutablePathType = "INVALID";
                    }
                    catch (NotSupportedException)
                    {
                        result.ExecutablePathType = "UNSUPPORTED";
                    }
                }

                resourceRequiresRuntime =
                    result.ExecutablePathType != "ABSOLUTE";

                break;

            case 50:

                result.ExecutionResourceKind = "PROPERTY EXE";
                result.RawArguments = target;


                result.ExecutablePathType =
                    ClassifyPath(result.ExecutablePath);

                resourceRequiresRuntime =
                    result.ExecutablePathType != "ABSOLUTE";

                break;

            default:

                return SetStatus(
                    result,
                    "UNSUPPORTED",
                    "지원하지 않는 EXE Base Type입니다.");
        }

        // 명령줄 인자를 따옴표와 역슬래시 규칙에 따라 분리
        if (!TryTokenize(
            result.RawArguments,
            out List<string> tokens))
        {
            return SetStatus(
                result,
                "INVALID",
                "명령줄 인자의 따옴표 형식을 해석할 수 없습니다.");
        }

        result.Arguments = tokens;

        // 인자에 포함된 경로 후보 수집
        AnalyzeResourceCandidates(result);

        if (resourceRequiresRuntime)
        {
            return SetStatus(
                result,
                "RUNTIME REQUIRED",
                "인자 구조를 분석했으나 실제 실행 리소스 경로 확인이 필요합니다.");
        }

        return SetStatus(
            result,
            "ESTIMATED",
            "실행 파일 및 명령줄 인자를 정적으로 분리했습니다.");
    }

    // Type 34 실행 파일과 인자 분리
    private static bool TrySplitExecutable(
        string commandLine,
        out string executable,
        out string arguments)
    {
        executable = "";
        arguments = "";

        string text = commandLine.TrimStart();

        if (text.Length == 0)
        {
            return false;
        }

        int end;

        if (text[0] == '"')
        {
            // 따옴표로 보호된 실행 파일 경로 처리
            end = text.IndexOf('"', 1);

            if (end < 0)
            {
                return false;
            }

            executable = text.Substring(1, end - 1);
            end++;

            if (end < text.Length &&
                !char.IsWhiteSpace(text[end]))
            {
                return false;
            }
        }
        else
        {
            // 따옴표가 없는 첫 번째 토큰 확인
            end = 0;

            while (end < text.Length &&
                   !char.IsWhiteSpace(text[end]))
            {
                end++;
            }

            executable = text.Substring(0, end);

            if (executable.Contains('"'))
            {
                return false;
            }

            // 공백이 포함된 비인용 경로는 임의로 확정하지 않음
            if (executable.Contains('\\') &&
                !executable.EndsWith(
                    ".exe",
                    StringComparison.OrdinalIgnoreCase) &&
                end < text.Length)
            {
                return false;
            }
        }

        if (string.IsNullOrWhiteSpace(executable))
        {
            return false;
        }

        arguments = text.Substring(end).TrimStart();

        return true;
    }

    // 제한적인 Windows 명령줄 인자 토큰화
    private static bool TryTokenize(
        string text,
        out List<string> tokens)
    {
        tokens = new List<string>();

        var current = new StringBuilder();

        bool inQuotes = false;
        bool tokenStarted = false;

        int index = 0;

        while (index < text.Length)
        {
            char character = text[index];

            // 따옴표 밖의 공백은 인자 구분자
            if (!inQuotes && char.IsWhiteSpace(character))
            {
                if (tokenStarted)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                    tokenStarted = false;
                }

                index++;
                continue;
            }

            // 따옴표 앞의 역슬래시 개수에 따른 처리
            if (character == '\\')
            {
                int start = index;

                while (index < text.Length &&
                       text[index] == '\\')
                {
                    index++;
                }

                int count = index - start;

                if (index < text.Length &&
                    text[index] == '"')
                {
                    current.Append('\\', count / 2);

                    if (count % 2 == 0)
                    {
                        inQuotes = !inQuotes;
                    }
                    else
                    {
                        current.Append('"');
                    }

                    index++;
                }
                else
                {
                    current.Append('\\', count);
                }

                tokenStarted = true;
                continue;
            }

            if (character == '"')
            {
                inQuotes = !inQuotes;
                tokenStarted = true;
                index++;
                continue;
            }

            current.Append(character);
            tokenStarted = true;
            index++;
        }

        // 닫히지 않은 따옴표는 보수적으로 오류 처리
        if (inQuotes)
        {
            tokens.Clear();
            return false;
        }

        if (tokenStarted)
        {
            tokens.Add(current.ToString());
        }

        return true;
    }

    // 명령줄에 포함된 경로의 정적 형식 분류
    private static string ClassifyPath(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "UNKNOWN";
        }

        if (value.Contains('[') ||
            value.Contains(']') ||
            value.Contains('%') ||
            value.Contains('$'))
        {
            return "UNRESOLVED";
        }

        // 실제 파일 시스템 접근 없이 문자열 형식만 검사
        if (value.IndexOfAny(Path.GetInvalidPathChars()) >= 0 ||
            value.Contains('*') ||
            value.Contains('?') ||
            value.Contains('"') ||
            value.Contains('<') ||
            value.Contains('>') ||
            value.Contains('|'))
        {
            return "INVALID";
        }

        if (value.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            value.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return "UNSUPPORTED";
        }

        try
        {
            if (Path.IsPathFullyQualified(value))
            {
                return "ABSOLUTE";
            }

            if (Path.IsPathRooted(value))
            {
                return "PARTIALLY QUALIFIED";
            }

            if (value.Contains('\\') ||
                value.Contains('/'))
            {
                return "RELATIVE";
            }
        }
        catch (ArgumentException)
        {
            return "INVALID";
        }

        return "NAME ONLY";
    }

    // 인자에서 파일 경로로 보이는 문자열을 후보로 수집
    private static void AnalyzeResourceCandidates(
        CustomActionCommandLineInfo result)
    {
        for (int i = 0; i < result.Arguments.Count; i++)
        {
            string value = result.Arguments[i];

            string previous = i > 0
                ? result.Arguments[i - 1]
                : "";

            string pathType = ClassifyPath(value);

            // 절대 경로와 명시적인 상대 경로만 일반 후보로 수집
            bool explicitPath =
                pathType == "ABSOLUTE" ||
                (pathType == "RELATIVE" &&
                 !value.StartsWith("-", StringComparison.Ordinal) &&
                 !value.StartsWith("/", StringComparison.Ordinal));

            if (!explicitPath)
            {
                continue;
            }

            result.ReferencedResources.Add(
                new CommandLineResourceInfo
                {
                    ArgumentIndex = i,
                    ArgumentName =
                        previous.StartsWith("-", StringComparison.Ordinal)
                            ? previous
                            : "",

                    OriginalValue = value,
                    PathType = pathType,

                    // 인자의 의미와 실제 파일 접근은 별도 확인 필요
                    ResourceKind = "PATH CANDIDATE",

                    ActualExistenceVerified = false,
                    RuntimeVerificationRequired = true
                });
        }
    }

    // 분석 상태 및 제한 사항 기록
    private static CustomActionCommandLineInfo SetStatus(
        CustomActionCommandLineInfo result,
        string status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        result.RuntimeExecutionVerified = false;
        result.RuntimePathVerified = false;
        result.RuntimeVerificationRequired = true;

        return result;
    }
}
