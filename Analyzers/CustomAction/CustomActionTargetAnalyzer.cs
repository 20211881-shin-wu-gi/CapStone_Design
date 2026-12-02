using System;

namespace MSIRiskAnalyzer;

// CustomAction 실행 유형별 Source 및 Target 의미 분석기
public static class CustomActionTargetAnalyzer
{
    public static CustomActionTargetInfo Analyze(
        CustomActionInfo action)
    {
        ArgumentNullException.ThrowIfNull(action);

        // 기존 CustomAction 분류기 재사용
        CustomActionClassification classification =
            CustomActionClassifier.Classify(action);

        var result = new CustomActionTargetInfo
        {
            ActionName = action.Action,
            OriginalType = action.Type,
            BaseType = classification.BaseType,
            ActionKind = classification.Kind,
            OriginalSource = action.Source ?? "",
            OriginalTarget = action.Target ?? "",

            RuntimeExecutionVerified = false,
            SourceReferenceVerified =
                MsiBinaryAnalyzer.UsesBinary(action.Type) &&
                action.BinaryReference?.ReferenceVerified == true,

            AnalysisLimitation =
                "Source 및 Target의 정적 의미만 분석합니다. " +
                "참조 대상의 존재 여부와 실제 실행 경로는 " +
                "별도 검증이 필요합니다."
        };

        // Base Type별 Source 및 Target 의미 분석
        switch (classification.BaseType)
        {
            case 1:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Binary,
                    CustomActionTargetKind.DllEntryPoint,
                    true, true, false, true);
                break;

            case 2:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Binary,
                    CustomActionTargetKind.CommandLineArguments,
                    true, false, true, true);
                break;

            case 5:
            case 6:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Binary,
                    CustomActionTargetKind.ScriptFunction,
                    true, false, false, true);
                break;

            case 17:
                SetSemantics(
                    result,
                    CustomActionSourceKind.File,
                    CustomActionTargetKind.DllEntryPoint,
                    true, true, false, true);
                break;

            case 18:
                SetSemantics(
                    result,
                    CustomActionSourceKind.File,
                    CustomActionTargetKind.CommandLineArguments,
                    true, false, true, true);
                break;

            case 19:
                SetSemantics(
                    result,
                    CustomActionSourceKind.None,
                    CustomActionTargetKind.ErrorMessage,
                    false, true, true, false);
                break;

            case 21:
            case 22:
                SetSemantics(
                    result,
                    CustomActionSourceKind.File,
                    CustomActionTargetKind.ScriptFunction,
                    true, false, false, true);
                break;

            case 34:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Directory,
                    CustomActionTargetKind.CommandLine,
                    true, true, true, true);
                break;

            case 35:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Directory,
                    CustomActionTargetKind.DirectoryValue,
                    true, true, true, false);
                break;

            case 37:
            case 38:
                SetSemantics(
                    result,
                    CustomActionSourceKind.None,
                    CustomActionTargetKind.InlineScript,
                    false, true, false, true);
                break;

            case 50:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Property,
                    CustomActionTargetKind.CommandLineArguments,
                    true, false, true, true);
                break;

            case 51:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Property,
                    CustomActionTargetKind.PropertyValue,
                    true, false, true, false);
                break;

            case 53:
            case 54:
                SetSemantics(
                    result,
                    CustomActionSourceKind.Property,
                    CustomActionTargetKind.ScriptFunction,
                    true, false, false, true);
                break;

            case 7:
            case 23:
            case 39:
                result.SourceKind =
                    CustomActionSourceKind.ConcurrentInstall;

                result.TargetKind =
                    CustomActionTargetKind.ConcurrentInstallArguments;

                result.AnalysisStatus =
                    CustomActionTargetAnalysisStatus.Unsupported;

                result.AnalysisReason =
                    "동시 설치 유형은 현재 상세 참조 분석 대상이 아닙니다.";

                return result;

            default:
                result.AnalysisStatus =
                    CustomActionTargetAnalysisStatus.Unsupported;

                result.AnalysisReason =
                    $"지원하지 않는 Base Type입니다: {result.BaseType}";

                return result;
        }

        // 원본 Source 참조값 보존
        if (result.SourceKind != CustomActionSourceKind.None)
        {
            result.SourceReference = result.OriginalSource;
        }

        // 필수 Source 누락 확인
        if (result.SourceRequired &&
            string.IsNullOrWhiteSpace(result.OriginalSource))
        {
            result.AnalysisStatus =
                CustomActionTargetAnalysisStatus.Invalid;

            result.AnalysisReason =
                "필수 Source 값이 존재하지 않습니다.";

            return result;
        }

        // Source를 사용하지 않는 유형의 비정상 입력 확인
        if (result.SourceKind == CustomActionSourceKind.None &&
            !string.IsNullOrEmpty(result.OriginalSource))
        {
            result.AnalysisStatus =
                CustomActionTargetAnalysisStatus.Invalid;

            result.AnalysisReason =
                "Source를 사용하지 않는 유형에 Source 값이 존재합니다.";

            return result;
        }

        // 필수 Target 누락 확인
        if (result.TargetRequired &&
            string.IsNullOrWhiteSpace(result.OriginalTarget))
        {
            result.AnalysisStatus =
                CustomActionTargetAnalysisStatus.Invalid;

            result.AnalysisReason =
                "필수 Target 값이 존재하지 않습니다.";

            return result;
        }

        // 의미 분석 완료
        result.AnalysisStatus =
            CustomActionTargetAnalysisStatus.Analyzed;

        result.AnalysisReason =
            "Base Type에 따른 Source 및 Target 의미 분석을 완료했습니다.";

        return result;
    }

    // 실행 유형별 분석 속성 설정
    private static void SetSemantics(
        CustomActionTargetInfo result,
        CustomActionSourceKind sourceKind,
        CustomActionTargetKind targetKind,
        bool sourceRequired,
        bool targetRequired,
        bool isFormattedTarget,
        bool isExecutionAction)
    {
        result.SourceKind = sourceKind;
        result.TargetKind = targetKind;
        result.SourceRequired = sourceRequired;
        result.TargetRequired = targetRequired;
        result.IsFormattedTarget = isFormattedTarget;
        result.IsExecutionAction = isExecutionAction;
    }
}
