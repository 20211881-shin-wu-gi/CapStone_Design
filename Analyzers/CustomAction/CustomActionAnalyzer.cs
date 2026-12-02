using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI 실행 시퀀스 정보
public sealed class CustomActionSequenceInfo
{
    public string TableName { get; set; } = "";

    public string Condition { get; set; } = "";

    public int Sequence { get; set; }
}

// MSI CustomAction 정보를 저장하는 데이터 모델
public sealed class CustomActionInfo
{
    public List<CustomActionPropertyLinkInfo> PropertyLinks
        { get; set; } = new();

    // Binary 테이블 참조 분석 결과
    public MsiBinaryReferenceResult? BinaryReference { get; set; }

    public string Action { get; set; } = "";

    public int Type { get; set; }

    public string Source { get; set; } = "";

    public string Target { get; set; } = "";

    public string Condition { get; set; } = "";

    // CustomAction이 등록된 실행 시퀀스 정보
    public List<CustomActionSequenceInfo> SequenceEntries
        { get; set; } = new();
}

// MSI CustomAction 테이블 추출 담당
public static class CustomActionAnalyzer
{
    private static readonly string[] SequenceTables =
    {
        "InstallExecuteSequence",
        "InstallUISequence",
        "AdminExecuteSequence",
        "AdminUISequence",
        "AdvtExecuteSequence"
    };

    // CustomAction 테이블에서 정보 추출
    public static List<CustomActionInfo> Read(
        IntPtr database)
    {
        // 테이블이 존재하지 않으면 빈 결과 반환
        if (!MsiDatabaseReader.TableExists(
            database, "CustomAction"))
        {
            return new List<CustomActionInfo>();
        }

        const string query =
            "SELECT `Action`, `Type`, `Source`, `Target` " +
            "FROM `CustomAction`";

        // 공통 모듈을 사용하여 CustomAction 정보 조회
        var actions = MsiDatabaseReader.ExecuteQuery(
            database,
            query,
            record => new CustomActionInfo
            {
                Action = MsiDatabaseReader.ReadString(record, 1),

                Type = MsiDatabaseReader.ReadInteger(record, 2)
                    ?? throw new InvalidOperationException(
                        "CustomAction Type 값이 NULL입니다."),

                Source = MsiDatabaseReader.ReadString(record, 3),

                Target = MsiDatabaseReader.ReadString(record, 4)
            });

        // 존재하는 실행 시퀀스 테이블만 수집
        var existingTables = new List<string>();

        foreach (string tableName in SequenceTables)
        {
            if (MsiDatabaseReader.TableExists(
                database, tableName))
            {
                existingTables.Add(tableName);
            }
        }

        // 개별 CustomAction의 실행 시퀀스 정보 연결
        var binaryInventory = MsiBinaryAnalyzer.Read(database);

        foreach (CustomActionInfo action in actions)
        {
            action.BinaryReference = MsiBinaryAnalyzer.Analyze(
                action, binaryInventory);

            action.SequenceEntries = ReadSequenceEntries(
                database,
                action.Action,
                existingTables);

            // 기존 Condition 속성 호환성 유지
            action.Condition = action.SequenceEntries.Find(
                s => s.TableName == "InstallExecuteSequence"
            )?.Condition ?? "(not found)";
        }

        CustomActionPropertyLinkAnalyzer.Attach(actions);
        return actions;
    }

    // 여러 MSI 실행 시퀀스에서 CustomAction 정보 조회
    private static List<CustomActionSequenceInfo>
        ReadSequenceEntries(
            IntPtr database,
            string action,
            List<string> existingTables)
    {
        var results = new List<CustomActionSequenceInfo>();

        string escapedAction = action.Replace("'", "''");

        foreach (string tableName in existingTables)
        {
            string query =
                $"SELECT `Condition`, `Sequence` FROM `{tableName}` " +
                $"WHERE `Action`='{escapedAction}'";

            // 조회 실패 시 오류를 숨기지 않고 상위 모듈로 전달
            var entries = MsiDatabaseReader.ExecuteQuery(
                database,
                query,
                record => new CustomActionSequenceInfo
                {
                    TableName = tableName,

                    Condition = MsiDatabaseReader.ReadString(
                        record, 1),

                    Sequence = MsiDatabaseReader.ReadInteger(
                        record, 2) ?? int.MinValue
                });

            results.AddRange(entries);
        }

        return results;
    }
}
