using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI Component 테이블 분석 담당
public static class MsiComponentAnalyzer
{
    // MSI Component 테이블의 전체 레코드 조회
    public static List<MsiComponentInfo> Read(
        IntPtr database,
        List<MsiDirectoryInfo>? directories)
    {
        // Component 테이블이 존재하지 않는 경우
        if (!MsiDatabaseReader.TableExists(
            database, "Component"))
        {
            return new List<MsiComponentInfo>();
        }

        // 구성 요소 원본 정보 조회
        const string query =
            "SELECT `Component`, `ComponentId`, " +
            "`Directory_`, `Attributes`, " +
            "`Condition`, `KeyPath` FROM `Component`";

        // 공통 데이터베이스 모듈을 이용하여 레코드 변환
        List<MsiComponentInfo> components =
            MsiDatabaseReader.ExecuteQuery(
                database,
                query,
                record => new MsiComponentInfo
                {
                    Component =
                        MsiDatabaseReader.ReadString(record, 1),

                    ComponentId =
                        MsiDatabaseReader.ReadString(record, 2),

                    DirectoryKey =
                        MsiDatabaseReader.ReadString(record, 3),

                    Attributes =
                        MsiDatabaseReader.ReadInteger(record, 4),

                    Condition =
                        MsiDatabaseReader.ReadString(record, 5),

                    KeyPath =
                        MsiDatabaseReader.ReadString(record, 6)
                });

        // 각 Component의 속성 및 기준 리소스 분석
        foreach (MsiComponentInfo component in components)
        {
            MsiComponentAttributeAnalyzer.Analyze(component);
        }

        // 기존 Directory 분석 결과 재사용
        if (components.Count > 0)
        {
            if (directories != null)
            {
                MsiComponentDirectoryAnalyzer.Analyze(
                    components,
                    directories);
            }
            else
            {
                // Directory 분석 오류와 참조 대상 누락을 구분
                foreach (MsiComponentInfo component in components)
                {
                    component.DirectoryReferenceStatus =
                        "NOT ANALYZED";

                    component.DirectoryReferenceReason =
                        "Directory 분석 오류로 참조 관계를 확인하지 못했습니다.";

                    component.TargetPathStatus =
                        "NOT ANALYZED";

                    component.TargetPathAnalysisReason =
                        "Directory 분석 결과를 사용할 수 없습니다.";

                    component.RuntimePathVerificationRequired = true;
                }
            }
        }

        return components;
    }
}
