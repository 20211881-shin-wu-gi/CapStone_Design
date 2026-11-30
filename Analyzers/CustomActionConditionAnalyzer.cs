using System;

namespace MSIRiskAnalyzer;

// CustomAction 실행 조건 분류
public enum CustomActionConditionKind
{
    Unknown,
    Unconditional,
    FreshInstall,
    InstalledState,
    Reinstall,
    FullRemoval,
    ExcludeFullRemoval,
    Upgrade,
    Complex
}

// 실행 조건 분석 결과
public sealed class CustomActionConditionResult
{
    public string OriginalCondition { get; set; } = "";

    public CustomActionConditionKind Kind { get; set; }
        = CustomActionConditionKind.Unknown;

    public string Description { get; set; } = "";

    public bool RequiresRuntimeEvaluation { get; set; } = true;
}

// MSI CustomAction 실행 조건 분석기
public static class CustomActionConditionAnalyzer
{
    public static CustomActionConditionResult Analyze(
        string? condition)
    {
        var result = new CustomActionConditionResult
        {
            OriginalCondition = condition ?? ""
        };

        // 조건 정보 조회 실패 처리
        if (condition == null ||
            condition == "(not found)" ||
            condition == "(query failed)" ||
            condition == "(fetch failed)")
        {
            result.Kind = CustomActionConditionKind.Unknown;
            result.Description = "실행 조건 정보를 확인할 수 없습니다.";

            return result;
        }

        // 조건식 앞뒤의 불필요한 공백 제거
        string normalized = condition.Trim();

        // 별도의 실행 조건이 없는 경우
        if (string.IsNullOrWhiteSpace(normalized))
        {
            result.Kind =
                CustomActionConditionKind.Unconditional;

            result.Description =
                "별도의 실행 조건이 설정되어 있지 않습니다.";

            result.RequiresRuntimeEvaluation = false;

            return result;
        }

        // 명확하게 식별 가능한 단순 조건식 분류
        switch (normalized)
        {
            case "NOT Installed":
                result.Kind =
                    CustomActionConditionKind.FreshInstall;

                result.Description =
                    "제품이 설치되지 않은 상태와 관련된 조건입니다.";
                break;

            case "Installed":
                result.Kind =
                    CustomActionConditionKind.InstalledState;

                result.Description =
                    "제품이 이미 설치된 상태와 관련된 조건입니다.";
                break;

            case "REINSTALL":
                result.Kind =
                    CustomActionConditionKind.Reinstall;

                result.Description =
                    "재설치 또는 복구와 관련된 조건입니다.";
                break;

            case "REMOVE=\"ALL\"":
            case "REMOVE~=\"ALL\"":
                result.Kind =
                    CustomActionConditionKind.FullRemoval;

                result.Description =
                    "전체 제품 제거와 관련된 조건입니다.";
                break;

            case "NOT REMOVE=\"ALL\"":
            case "NOT REMOVE~=\"ALL\"":
                result.Kind =
                    CustomActionConditionKind.ExcludeFullRemoval;

                result.Description =
                    "전체 제품 제거가 아닌 상황과 관련된 조건입니다.";
                break;

            case "UPGRADINGPRODUCTCODE":
                result.Kind =
                    CustomActionConditionKind.Upgrade;

                result.Description =
                    "제품 업그레이드 과정과 관련된 조건입니다.";
                break;

            default:
                result.Kind =
                    CustomActionConditionKind.Complex;

                result.Description =
                    "현재 단순 조건 분류 규칙으로 해석할 수 없습니다. 추가 분석이 필요합니다.";
                break;
        }

        return result;
    }
}
