namespace MSIRiskAnalyzer;

// MSI Component 예상 설치 디렉터리 분석
public static class MsiComponentPathResolver
{
    // 이전 경로 분석 결과 초기화
    public static void Reset(MsiComponentInfo component)
    {
        component.TargetPathStatus = "INVALID";
        component.EstimatedTargetPath = "";

        component.TargetPathAnalysisReason =
            "유효한 Directory 참조 관계가 필요합니다.";

        component.RuntimePathVerificationRequired = true;
    }

    // 연결된 Directory의 경로 분석 결과 활용
    public static void Analyze(
        MsiComponentInfo component,
        MsiDirectoryInfo directory)
    {
        // 이전 분석 결과 초기화
        Reset(component);

        // 실제 설치 경로는 실행 시점 검증 필요
        component.RuntimePathVerificationRequired = true;

        // 기존 Directory 경로 분석 결과 확인
        switch (directory.TargetPathStatus)
        {
            case "ESTIMATED":

                // 예상 경로가 누락된 경우
                if (string.IsNullOrWhiteSpace(
                    directory.EstimatedTargetPath))
                {
                    component.TargetPathStatus = "INVALID";

                    component.TargetPathAnalysisReason =
                        "Directory의 예상 설치 경로가 누락되었습니다.";

                    return;
                }

                // 기존 Directory 예상 경로 재사용
                component.TargetPathStatus = "ESTIMATED";

                component.EstimatedTargetPath =
                    directory.EstimatedTargetPath;

                component.TargetPathAnalysisReason =
                    "연결된 Directory의 예상 설치 경로를 적용했습니다. " +
                    directory.TargetPathAnalysisReason;

                break;

            case "RUNTIME REQUIRED":

                // 설치 실행 시점 정보가 필요한 경우
                component.TargetPathStatus = "RUNTIME REQUIRED";

                component.TargetPathAnalysisReason =
                    directory.TargetPathAnalysisReason;

                break;

            case "INVALID":

                // 유효하지 않은 Directory 경로
                component.TargetPathStatus = "INVALID";

                component.TargetPathAnalysisReason =
                    directory.TargetPathAnalysisReason;

                break;

            case "UNSUPPORTED":

                // 현재 지원하지 않는 경로 형식
                component.TargetPathStatus = "UNSUPPORTED";

                component.TargetPathAnalysisReason =
                    directory.TargetPathAnalysisReason;

                break;

            default:

                // 확인되지 않은 경로 분석 상태
                component.TargetPathStatus = "NOT ANALYZED";

                component.TargetPathAnalysisReason =
                    $"Directory 경로 분석 상태를 확인할 수 없습니다: " +
                    directory.TargetPathStatus;

                break;
        }
    }
}
