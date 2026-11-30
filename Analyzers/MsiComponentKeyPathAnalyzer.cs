using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI Component의 FILE KeyPath 참조 검증 담당
public static class MsiComponentKeyPathAnalyzer
{
    // 전체 Component의 FILE KeyPath 참조 검증
    public static void Analyze(
        List<MsiComponentInfo>? components,
        List<MsiFileInfo>? files)
    {
        // Component 분석 결과가 없는 경우
        if (components == null)
            return;

        // File 식별 키를 기준으로 조회 사전 구성
        var fileMap =
            new Dictionary<string, MsiFileInfo>(
                StringComparer.Ordinal);

        var duplicateFileKeys =
            new HashSet<string>(StringComparer.Ordinal);

        // Component 식별 키 중복 확인
        var componentKeys =
            new HashSet<string>(StringComparer.Ordinal);

        var duplicateComponentKeys =
            new HashSet<string>(StringComparer.Ordinal);

        foreach (MsiComponentInfo component in components)
        {
            if (string.IsNullOrWhiteSpace(
                component.Component))
            {
                continue;
            }

            if (!componentKeys.Add(component.Component))
            {
                duplicateComponentKeys.Add(
                    component.Component);
            }
        }

        // File 분석 결과가 존재하는 경우 조회 사전 구성
        if (files != null)
        {
            foreach (MsiFileInfo file in files)
            {
                if (string.IsNullOrWhiteSpace(file.File))
                    continue;

                if (!fileMap.TryAdd(file.File, file))
                {
                    duplicateFileKeys.Add(file.File);
                }
            }
        }

        // 개별 Component의 KeyPath 참조 검증
        foreach (MsiComponentInfo component in components)
        {
            AnalyzeReference(
                component,
                files != null,
                fileMap,
                duplicateFileKeys,
                duplicateComponentKeys);
        }
    }

    // 개별 Component의 FILE KeyPath 참조 검증
    private static void AnalyzeReference(
        MsiComponentInfo component,
        bool fileAnalysisAvailable,
        Dictionary<string, MsiFileInfo> fileMap,
        HashSet<string> duplicateFileKeys,
        HashSet<string> duplicateComponentKeys)
    {
        // 이전 참조 검증 결과 초기화
        Reset(component);

        // KeyPath 유형 분석이 완료되지 않은 경우
        if (component.KeyPathType == "INVALID" ||
            component.KeyPathType == "UNKNOWN" ||
            component.KeyPathType == "NOT ANALYZED")
        {
            SetResult(
                component,
                "NOT ANALYZED",
                $"KeyPath 유형을 확인할 수 없습니다: " +
                component.KeyPathType);

            return;
        }

        // FILE 유형이 아닌 KeyPath 제외
        if (component.KeyPathType != "FILE")
        {
            SetResult(
                component,
                "NOT APPLICABLE",
                $"FILE 유형의 KeyPath가 아닙니다: " +
                component.KeyPathType);

            return;
        }

        // 필수 식별 키 누락 검사
        if (string.IsNullOrWhiteSpace(component.Component) ||
            string.IsNullOrWhiteSpace(component.KeyPath))
        {
            SetResult(
                component,
                "INVALID REFERENCE",
                "Component 또는 KeyPath 식별 키가 누락되었습니다.");

            return;
        }

        // Component 식별 키 중복 검사
        if (duplicateComponentKeys.Contains(
            component.Component))
        {
            SetResult(
                component,
                "AMBIGUOUS REFERENCE",
                $"동일한 Component 키가 중복되어 있습니다: " +
                component.Component);

            return;
        }

        // File 분석 결과를 사용할 수 없는 경우
        if (!fileAnalysisAvailable)
        {
            SetResult(
                component,
                "NOT ANALYZED",
                "File 테이블 분석 결과를 사용할 수 없습니다.");

            return;
        }

        // File 식별 키 중복 검사
        if (duplicateFileKeys.Contains(component.KeyPath))
        {
            SetResult(
                component,
                "AMBIGUOUS REFERENCE",
                $"동일한 File 키가 중복되어 있습니다: " +
                component.KeyPath);

            return;
        }

        // 참조 대상 File 레코드 존재 여부 확인
        if (!fileMap.TryGetValue(
            component.KeyPath,
            out MsiFileInfo? file))
        {
            SetResult(
                component,
                "MISSING FILE",
                $"KeyPath가 참조하는 File을 찾을 수 없습니다: " +
                component.KeyPath);

            return;
        }

        // 참조 대상 File의 Component 키 누락 검사
        if (string.IsNullOrWhiteSpace(file.ComponentKey))
        {
            SetResult(
                component,
                "INVALID REFERENCE",
                "참조 대상 File의 Component 키가 누락되었습니다.");

            return;
        }

        // 참조 대상 File의 소속 Component 확인
        if (!string.Equals(
            component.Component,
            file.ComponentKey,
            StringComparison.Ordinal))
        {
            SetResult(
                component,
                "COMPONENT MISMATCH",
                $"참조 대상 File이 다른 Component에 속합니다. " +
                $"Expected: {component.Component}, " +
                $"Actual: {file.ComponentKey}");

            return;
        }

        // MSI 내부의 FILE KeyPath 참조 관계 확인 완료
        component.KeyPathReferenceStatus =
            "REFERENCE VERIFIED";

        component.KeyPathReferenceReason =
            "KeyPath가 참조하는 File 레코드가 존재하며 " +
            "소속 Component 식별 키가 일치합니다.";

        component.ReferencedFileKey = file.File;

        // 예상 설치 경로가 계산된 경우에만 경로 연결
        if (file.TargetPathStatus == "ESTIMATED")
        {
            component.ReferencedFileEstimatedPath =
                file.EstimatedTargetPath;
        }
    }

    // 이전 KeyPath 참조 검증 결과 초기화
    private static void Reset(MsiComponentInfo component)
    {
        component.KeyPathReferenceStatus =
            "NOT ANALYZED";

        component.KeyPathReferenceReason = "";
        component.ReferencedFileKey = "";
        component.ReferencedFileEstimatedPath = "";
    }

    // 참조 검증 상태 및 설명 기록
    private static void SetResult(
        MsiComponentInfo component,
        string status,
        string reason)
    {
        component.KeyPathReferenceStatus = status;
        component.KeyPathReferenceReason = reason;
        component.ReferencedFileKey = "";
        component.ReferencedFileEstimatedPath = "";
    }
}
