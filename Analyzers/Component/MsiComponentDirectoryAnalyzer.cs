using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI Component와 Directory 참조 관계 분석
public static class MsiComponentDirectoryAnalyzer
{
    // 전체 Component의 Directory 참조 관계 분석
    public static void Analyze(
        List<MsiComponentInfo> components,
        List<MsiDirectoryInfo> directories)
    {
        // Directory 키를 기준으로 조회 사전 구성
        var directoryMap =
            new Dictionary<string, MsiDirectoryInfo>(
                StringComparer.Ordinal);

        // 중복된 Directory 키를 별도로 관리
        var duplicateKeys =
            new HashSet<string>(StringComparer.Ordinal);

        foreach (MsiDirectoryInfo directory in directories)
        {
            // 식별 키가 없는 레코드는 조회 대상에서 제외
            if (string.IsNullOrEmpty(directory.Directory))
                continue;

            // 동일한 키가 존재하면 중복 참조로 기록
            if (!directoryMap.TryAdd(
                directory.Directory, directory))
            {
                duplicateKeys.Add(directory.Directory);
            }
        }

        // 각 Component의 Directory 참조 분석
        foreach (MsiComponentInfo component in components)
        {
            AnalyzeReference(
                component,
                directoryMap,
                duplicateKeys);
        }
    }

    // 개별 Component의 Directory 참조 분석
    private static void AnalyzeReference(
        MsiComponentInfo component,
        Dictionary<string, MsiDirectoryInfo> directoryMap,
        HashSet<string> duplicateKeys)
    {
        // 이전 분석 결과 초기화
        component.DirectoryReferenceStatus =
            "NOT ANALYZED";

        component.DirectoryReferenceReason = "";
        component.DirectoryHierarchyPath = "";
        component.DirectoryHierarchyDepth = null;

        // 이전 Component 경로 분석 결과 초기화
        MsiComponentPathResolver.Reset(component);

        // Directory 참조 키가 없는 경우
        if (string.IsNullOrWhiteSpace(
            component.DirectoryKey))
        {
            component.DirectoryReferenceStatus =
                "INVALID REFERENCE";

            component.DirectoryReferenceReason =
                "Component의 Directory 참조 키가 존재하지 않습니다.";

            return;
        }

        // 동일한 Directory 키가 중복된 경우
        if (duplicateKeys.Contains(
            component.DirectoryKey))
        {
            component.DirectoryReferenceStatus =
                "AMBIGUOUS REFERENCE";

            component.DirectoryReferenceReason =
                $"동일한 Directory 키가 중복되어 있습니다: " +
                component.DirectoryKey;

            return;
        }

        // 참조 대상 Directory가 존재하지 않는 경우
        if (!directoryMap.TryGetValue(
            component.DirectoryKey,
            out MsiDirectoryInfo? directory))
        {
            component.DirectoryReferenceStatus =
                "MISSING DIRECTORY";

            component.DirectoryReferenceReason =
                $"참조 대상 Directory를 찾을 수 없습니다: " +
                component.DirectoryKey;

            return;
        }

        // 기존 Directory 계층 분석 결과 연결
        component.DirectoryHierarchyPath =
            directory.HierarchyPath;

        component.DirectoryHierarchyDepth =
            directory.HierarchyDepth;

        // 연결된 Directory의 계층 구조 확인
        if (directory.HierarchyStatus != "RESOLVED")
        {
            component.DirectoryReferenceStatus =
                "INVALID HIERARCHY";

            component.DirectoryReferenceReason =
                $"참조 대상 Directory의 계층 구조를 해결하지 못했습니다. " +
                $"상태: {directory.HierarchyStatus}, " +
                $"설명: {directory.HierarchyAnalysisReason}";

            return;
        }

        // 연결된 Directory의 예상 설치 경로 분석
        MsiComponentPathResolver.Analyze(
            component,
            directory);

        // 정상적인 Directory 참조 관계 확인
        component.DirectoryReferenceStatus =
            "RESOLVED";

        component.DirectoryReferenceReason =
            $"Component와 Directory의 참조 관계를 확인했습니다: " +
            component.DirectoryKey;
    }
}
