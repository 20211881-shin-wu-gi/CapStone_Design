using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI File과 Component 참조 관계 분석
public static class MsiFileComponentAnalyzer
{
    // 전체 File 레코드의 Component 참조 관계 분석
    public static void Analyze(
        List<MsiFileInfo> files,
        List<MsiComponentInfo>? components)
    {
        // Component 분석 결과를 사용할 수 없는 경우
        if (components == null)
        {
            foreach (MsiFileInfo file in files)
            {
                Reset(file);

                file.ComponentReferenceReason =
                    "Component 분석 결과를 사용할 수 없습니다.";

                file.KeyPathRelationshipReason =
                    "Component 분석 결과가 필요합니다.";

                file.TargetPathAnalysisReason =
                    "Component 분석 결과가 필요합니다.";
            }

            return;
        }

        // Component 식별 키를 기준으로 조회 사전 구성
        var componentMap =
            new Dictionary<string, MsiComponentInfo>(
                StringComparer.Ordinal);

        // 중복 Component 식별 키 관리
        var duplicateKeys =
            new HashSet<string>(StringComparer.Ordinal);

        foreach (MsiComponentInfo component in components)
        {
            // 식별 키가 없는 Component 제외
            if (string.IsNullOrWhiteSpace(
                component.Component))
            {
                continue;
            }

            // 동일한 Component 키 중복 검사
            if (!componentMap.TryAdd(
                component.Component,
                component))
            {
                duplicateKeys.Add(component.Component);
            }
        }

        // 개별 File의 Component 참조 관계 분석
        foreach (MsiFileInfo file in files)
        {
            AnalyzeReference(
                file,
                componentMap,
                duplicateKeys);
        }
    }

    // 개별 File의 Component 참조 관계 분석
    private static void AnalyzeReference(
        MsiFileInfo file,
        Dictionary<string, MsiComponentInfo> componentMap,
        HashSet<string> duplicateKeys)
    {
        // 이전 분석 결과 초기화
        Reset(file);

        // Component 참조 키 누락 검사
        if (string.IsNullOrWhiteSpace(
            file.ComponentKey))
        {
            file.ComponentReferenceStatus =
                "INVALID REFERENCE";

            file.ComponentReferenceReason =
                "File의 Component 참조 키가 존재하지 않습니다.";

            return;
        }

        // Component 참조 키 중복 검사
        if (duplicateKeys.Contains(
            file.ComponentKey))
        {
            file.ComponentReferenceStatus =
                "AMBIGUOUS REFERENCE";

            file.ComponentReferenceReason =
                $"동일한 Component 키가 중복되어 있습니다: " +
                file.ComponentKey;

            return;
        }

        // 참조 대상 Component 존재 여부 확인
        if (!componentMap.TryGetValue(
            file.ComponentKey,
            out MsiComponentInfo? component))
        {
            file.ComponentReferenceStatus =
                "MISSING COMPONENT";

            file.ComponentReferenceReason =
                $"참조 대상 Component를 찾을 수 없습니다: " +
                file.ComponentKey;

            return;
        }

        // 정상적인 Component 참조 관계 확인
        file.ComponentReferenceStatus =
            "RESOLVED";

        file.ComponentReferenceReason =
            $"File과 Component의 참조 관계를 확인했습니다: " +
            file.ComponentKey;

        // 연결된 Component 정보 재사용
        file.ComponentId =
            component.ComponentId;

        file.DirectoryKey =
            component.DirectoryKey;

        // 기존 Directory 참조 분석 결과 재사용
        file.DirectoryReferenceStatus =
            component.DirectoryReferenceStatus;

        file.DirectoryHierarchyPath =
            component.DirectoryHierarchyPath;

        file.DirectoryHierarchyDepth =
            component.DirectoryHierarchyDepth;

        // 기존 Component의 예상 설치 디렉터리 상태 재사용
        file.TargetDirectoryStatus =
            component.TargetPathStatus;

        // 예상 설치 디렉터리가 유효한 경우에만 경로 연결
        if (component.DirectoryReferenceStatus == "RESOLVED" &&
            component.TargetPathStatus == "ESTIMATED" &&
            !string.IsNullOrWhiteSpace(
                component.EstimatedTargetPath))
        {
            file.EstimatedTargetDirectory =
                component.EstimatedTargetPath;
        }

        // Component의 KeyPath와 현재 File의 관계 분석
        AnalyzeKeyPathRelationship(
            file,
            component);
    }

    // 현재 File이 Component의 기준 파일인지 분석
    private static void AnalyzeKeyPathRelationship(
        MsiFileInfo file,
        MsiComponentInfo component)
    {
        // KeyPath 유형이 정상적으로 해석되지 않은 경우
        if (component.KeyPathType == "INVALID" ||
            component.KeyPathType == "UNKNOWN" ||
            component.KeyPathType == "NOT ANALYZED")
        {
            file.KeyPathRelationshipStatus =
                "NOT ANALYZED";

            file.KeyPathRelationshipReason =
                $"Component의 KeyPath 유형을 확인할 수 없습니다: " +
                component.KeyPathType;

            return;
        }

        // 파일이 아닌 다른 유형의 KeyPath
        if (component.KeyPathType != "FILE")
        {
            file.KeyPathRelationshipStatus =
                "NOT APPLICABLE";

            file.KeyPathRelationshipReason =
                $"Component의 KeyPath 유형이 FILE이 아닙니다: " +
                component.KeyPathType;

            return;
        }

        // File 또는 KeyPath 식별 키 누락 검사
        if (string.IsNullOrWhiteSpace(file.File) ||
            string.IsNullOrWhiteSpace(component.KeyPath))
        {
            file.KeyPathRelationshipStatus =
                "NOT ANALYZED";

            file.KeyPathRelationshipReason =
                "File 또는 KeyPath 식별 키가 누락되었습니다.";

            return;
        }

        // Component의 기준 파일 식별 키와 현재 File 키 비교
        if (string.Equals(
            component.KeyPath,
            file.File,
            StringComparison.Ordinal))
        {
            file.KeyPathRelationshipStatus =
                "KEY FILE";

            file.KeyPathRelationshipReason =
                "현재 File 키가 소속 Component의 KeyPath와 일치합니다.";
        }
        else
        {
            file.KeyPathRelationshipStatus =
                "NON-KEY FILE";

            file.KeyPathRelationshipReason =
                "현재 File은 해당 Component에 속하지만 기준 파일은 아닙니다.";
        }
    }

    // 이전 참조 관계 및 경로 분석 결과 초기화
    private static void Reset(MsiFileInfo file)
    {
        file.ComponentReferenceStatus =
            "NOT ANALYZED";

        file.ComponentReferenceReason = "";

        file.ComponentId = "";
        file.DirectoryKey = "";

        file.DirectoryReferenceStatus =
            "NOT ANALYZED";

        file.DirectoryHierarchyPath = "";
        file.DirectoryHierarchyDepth = null;

        file.KeyPathRelationshipStatus =
            "NOT ANALYZED";

        file.KeyPathRelationshipReason =
            "유효한 Component 참조 관계가 필요합니다.";

        file.TargetDirectoryStatus =
            "NOT ANALYZED";

        file.EstimatedTargetDirectory = "";

        file.TargetPathStatus =
            "NOT ANALYZED";

        file.EstimatedTargetPath = "";

        file.TargetPathAnalysisReason =
            "예상 설치 파일 경로 분석이 수행되지 않았습니다.";

        file.RuntimePathVerificationRequired = true;
    }
}
