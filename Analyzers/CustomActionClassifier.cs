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

// CustomAction 분류 결과
public sealed class CustomActionClassification
{
    public int OriginalType { get; set; }

    public int BaseType { get; set; }

    public CustomActionKind Kind { get; set; }

    public string Description { get; set; } = "";

    public string SourceDescription { get; set; } = "";

    public string TargetDescription { get; set; } = "";

    public bool IsDeferred { get; set; }

    public bool NoImpersonate { get; set; }

    public bool Is64BitScript { get; set; }
}

// MSI CustomAction 유형 분류기
public static class CustomActionClassifier
{
    // 기본 유형과 선택적 실행 플래그를 구분하기 위한 마스크
    private const int BaseTypeMask = 0x003F;

    private const int InScriptFlag = 0x0400;
    private const int NoImpersonateFlag = 0x0800;
    private const int Script64BitFlag = 0x10000;

    public static CustomActionClassification Classify(
        CustomActionInfo action)
    {
        if (action == null)
            throw new ArgumentNullException(nameof(action));

        int baseType = action.Type & BaseTypeMask;

        var result = new CustomActionClassification
        {
            OriginalType = action.Type,
            BaseType = baseType,
            IsDeferred =
                (action.Type & InScriptFlag) != 0,
            NoImpersonate =
                (action.Type & NoImpersonateFlag) != 0,
            Is64BitScript =
                (action.Type & Script64BitFlag) != 0
        };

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
