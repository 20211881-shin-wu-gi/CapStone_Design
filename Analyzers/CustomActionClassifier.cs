using System;

namespace MSIRiskAnalyzer;

// CustomAction 실행 유형
public enum CustomActionKind
{
    Dll,
    Exe,
    JScript,
    VBScript,
    Error,
    SetDirectory,
    SetProperty,
    ConcurrentInstall,
    Unknown
}

// CustomAction 실행 모드
public enum CustomActionExecutionMode
{
    Immediate,
    Deferred,
    Rollback,
    Commit,
    Invalid
}

// CustomAction 분류 결과
public sealed class CustomActionClassification
{
    public int OriginalType { get; set; }

    public int BaseType { get; set; }

    public CustomActionKind Kind { get; set; }

    public string Description { get; set; } = "";

    public string SourceDescription { get; set; } = "";

    public string TargetDescription { get; set; } = "";

    // 설치 스크립트 실행 플래그
    public bool IsInScript { get; set; }

    // 기존 분석 코드와의 호환성을 위해 유지
    public bool IsDeferred { get; set; }

    public bool NoImpersonate { get; set; }

    public bool Is64BitScript { get; set; }

    // 세분화된 실행 모드
    public CustomActionExecutionMode ExecutionMode { get; set; }

    public string ExecutionModeDescription { get; set; } = "";

    // 실행 모드 플래그 조합의 유효성
    public bool IsExecutionModeValid { get; set; }

    // 고권한 실행 후보 여부
    public bool IsElevatedCandidate { get; set; }
}

// MSI CustomAction 유형 분류기
public static class CustomActionClassifier
{
    private const int BaseTypeMask = 0x003F;

    private const int RollbackFlag = 0x0100;
    private const int CommitFlag = 0x0200;
    private const int InScriptFlag = 0x0400;
    private const int NoImpersonateFlag = 0x0800;
    private const int Script64BitFlag = 0x10000;

    public static CustomActionClassification Classify(
        CustomActionInfo action)
    {
        if (action == null)
            throw new ArgumentNullException(nameof(action));

        int baseType = action.Type & BaseTypeMask;

        bool isInScript =
            (action.Type & InScriptFlag) != 0;

        bool noImpersonate =
            (action.Type & NoImpersonateFlag) != 0;

        var result = new CustomActionClassification
        {
            OriginalType = action.Type,
            BaseType = baseType,

            IsInScript = isInScript,

            // 기존 코드의 판정 방식 유지
            IsDeferred = isInScript,

            NoImpersonate = noImpersonate,

            Is64BitScript =
                (action.Type & Script64BitFlag) != 0
        };

        // 실행 모드 분석
        AnalyzeExecutionMode(result);

        // 고권한 실행 후보 판정
        result.IsElevatedCandidate =
            result.IsInScript &&
            result.NoImpersonate &&
            result.IsExecutionModeValid;

        // 기본 CustomAction 유형 분류
        switch (baseType)
        {
            case 1:
                SetResult(
                    result,
                    CustomActionKind.Dll,
                    "Binary 테이블에 저장된 DLL 실행",
                    "Binary 테이블 키",
                    "DLL 진입점");
                break;

            case 2:
                SetResult(
                    result,
                    CustomActionKind.Exe,
                    "Binary 테이블에 저장된 EXE 실행",
                    "Binary 테이블 키",
                    "실행 명령줄");
                break;

            case 5:
            case 21:
            case 37:
            case 53:
                SetResult(
                    result,
                    CustomActionKind.JScript,
                    "JScript 실행",
                    GetScriptSource(baseType),
                    "JScript 함수 또는 스크립트");
                break;

            case 6:
            case 22:
            case 38:
            case 54:
                SetResult(
                    result,
                    CustomActionKind.VBScript,
                    "VBScript 실행",
                    GetScriptSource(baseType),
                    "VBScript 함수 또는 스크립트");
                break;

            case 7:
            case 23:
            case 39:
                SetResult(
                    result,
                    CustomActionKind.ConcurrentInstall,
                    "동시 설치 관련 CustomAction",
                    "MSI 설치 정보",
                    "동시 설치 실행");
                break;

            case 17:
                SetResult(
                    result,
                    CustomActionKind.Dll,
                    "설치된 파일 기반 DLL 실행",
                    "File 테이블 키",
                    "DLL 진입점");
                break;

            case 18:
                SetResult(
                    result,
                    CustomActionKind.Exe,
                    "설치된 파일 기반 EXE 실행",
                    "File 테이블 키",
                    "실행 명령줄");
                break;

            case 19:
                SetResult(
                    result,
                    CustomActionKind.Error,
                    "설치 중 오류 메시지 표시",
                    "없음",
                    "오류 메시지");
                break;

            case 34:
                SetResult(
                    result,
                    CustomActionKind.Exe,
                    "Directory 기반 EXE 실행",
                    "Directory 테이블 키",
                    "실행 파일 경로 및 명령줄");
                break;

            case 35:
                SetResult(
                    result,
                    CustomActionKind.SetDirectory,
                    "디렉터리 속성 설정",
                    "Directory 테이블 키",
                    "디렉터리 경로");
                break;

            case 50:
                SetResult(
                    result,
                    CustomActionKind.Exe,
                    "Property 기반 EXE 실행",
                    "Property 테이블 키",
                    "실행 명령줄");
                break;

            case 51:
                SetResult(
                    result,
                    CustomActionKind.SetProperty,
                    "MSI 속성 설정",
                    "Property 테이블 키",
                    "속성 값");
                break;

            default:
                SetResult(
                    result,
                    CustomActionKind.Unknown,
                    "지원되지 않거나 확인되지 않은 CustomAction 유형",
                    "추가 확인 필요",
                    "추가 확인 필요");
                break;
        }

        return result;
    }

    // CustomAction 실행 모드 분석
    private static void AnalyzeExecutionMode(
        CustomActionClassification result)
    {
        result.IsExecutionModeValid = true;

        // 설치 스크립트 실행 플래그가 없는 경우
        if (!result.IsInScript)
        {
            result.ExecutionMode =
                CustomActionExecutionMode.Immediate;

            result.ExecutionModeDescription =
                "설치 시퀀스 처리 중 즉시 실행되는 방식입니다.";

            return;
        }

        bool rollback =
            (result.OriginalType & RollbackFlag) != 0;

        bool commit =
            (result.OriginalType & CommitFlag) != 0;

        // Rollback과 Commit이 동시에 설정된 경우
        if (rollback && commit)
        {
            result.ExecutionMode =
                CustomActionExecutionMode.Invalid;

            result.ExecutionModeDescription =
                "Rollback과 Commit 플래그가 동시에 설정되어 있습니다.";

            result.IsExecutionModeValid = false;

            return;
        }

        // 롤백 실행 모드
        if (rollback)
        {
            result.ExecutionMode =
                CustomActionExecutionMode.Rollback;

            result.ExecutionModeDescription =
                "설치 롤백 과정에서 실행되는 방식입니다.";

            return;
        }

        // 커밋 실행 모드
        if (commit)
        {
            result.ExecutionMode =
                CustomActionExecutionMode.Commit;

            result.ExecutionModeDescription =
                "설치 스크립트가 성공적으로 처리된 후 실행되는 방식입니다.";

            return;
        }

        // 일반 지연 실행 모드
        result.ExecutionMode =
            CustomActionExecutionMode.Deferred;

        result.ExecutionModeDescription =
            "설치 스크립트 처리 과정에서 지연 실행되는 방식입니다.";
    }

    // 분류 결과 설정
    private static void SetResult(
        CustomActionClassification result,
        CustomActionKind kind,
        string description,
        string sourceDescription,
        string targetDescription)
    {
        result.Kind = kind;
        result.Description = description;
        result.SourceDescription = sourceDescription;
        result.TargetDescription = targetDescription;
    }

    // 스크립트 저장 위치 분류
    private static string GetScriptSource(int baseType)
    {
        return baseType switch
        {
            5 or 6 => "Binary 테이블",
            21 or 22 => "File 테이블",
            37 or 38 => "CustomAction 테이블",
            53 or 54 => "Property 테이블",
            _ => "확인 필요"
        };
    }
}
