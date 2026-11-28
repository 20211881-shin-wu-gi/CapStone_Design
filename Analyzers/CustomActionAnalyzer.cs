using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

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

    [DllImport("msi.dll",
        CharSet = CharSet.Unicode,
        EntryPoint = "MsiDatabaseOpenViewW")]
    private static extern uint MsiDatabaseOpenView(
        IntPtr database,
        string query,
        out IntPtr view);

    [DllImport("msi.dll")]
    private static extern uint MsiViewExecute(
        IntPtr view,
        IntPtr record);

    [DllImport("msi.dll")]
    private static extern uint MsiViewFetch(
        IntPtr view,
        out IntPtr record);

    [DllImport("msi.dll",
        CharSet = CharSet.Unicode,
        EntryPoint = "MsiRecordGetStringW")]
    private static extern uint MsiRecordGetString(
        IntPtr record,
        uint field,
        StringBuilder value,
        ref uint size);

    [DllImport("msi.dll")]
    private static extern int MsiRecordGetInteger(
        IntPtr record,
        uint field);

    [DllImport("msi.dll")]
    private static extern uint MsiCloseHandle(
        IntPtr handle);

    // CustomAction 테이블에서 정보 추출
    public static List<CustomActionInfo> Read(
        IntPtr database)
    {
        var actions = new List<CustomActionInfo>();

        const string query =
            "SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`";

        uint status = MsiDatabaseOpenView(
            database,
            query,
            out IntPtr view);

        if (status != 0)
            throw new Exception(
                $"CustomAction 조회 실패: {status}");

        try
        {
            status = MsiViewExecute(
                view,
                IntPtr.Zero);

            if (status != 0)
                throw new Exception(
                    $"CustomAction 실행 실패: {status}");

            while (true)
            {
                status = MsiViewFetch(
                    view,
                    out IntPtr record);

                if (status == 259)
                    break;

                if (status != 0)
                    throw new Exception(
                        $"CustomAction 결과 조회 실패: {status}");

                try
                {
                    string action = ReadString(record, 1);

                    int type = MsiRecordGetInteger(
                        record, 2);

                    string source = ReadString(record, 3);

                    string target = ReadString(record, 4);

                    // 실행 시퀀스 정보 수집
                    List<CustomActionSequenceInfo> sequences =
                        ReadSequenceEntries(database, action);

                    // 기존 Condition 속성 호환성 유지
                    string condition =
                        sequences.Find(
                            s => s.TableName == "InstallExecuteSequence"
                        )?.Condition ?? "(not found)";

                    actions.Add(new CustomActionInfo
                    {
                        Action = action,
                        Type = type,
                        Source = source,
                        Target = target,
                        Condition = condition,
                        SequenceEntries = sequences
                    });
                }
                finally
                {
                    MsiCloseHandle(record);
                }
            }
        }
        finally
        {
            MsiCloseHandle(view);
        }

        return actions;
    }

    // 여러 MSI 실행 시퀀스에서 CustomAction 정보 조회
    private static List<CustomActionSequenceInfo>
        ReadSequenceEntries(
            IntPtr database,
            string action)
    {
        var results = new List<CustomActionSequenceInfo>();

        string escapedAction = action.Replace("'", "''");

        foreach (string tableName in SequenceTables)
        {
            string query =
                $"SELECT `Condition`, `Sequence` FROM `{tableName}` " +
                $"WHERE `Action`='{escapedAction}'";

            uint status = MsiDatabaseOpenView(
                database,
                query,
                out IntPtr view);

            // 해당 MSI에 테이블이 없으면 다음 테이블 확인
            if (status != 0)
                continue;

            try
            {
                status = MsiViewExecute(
                    view,
                    IntPtr.Zero);

                if (status != 0)
                    continue;

                while (true)
                {
                    status = MsiViewFetch(
                        view,
                        out IntPtr record);

                    if (status == 259)
                        break;

                    if (status != 0)
                        break;

                    try
                    {
                        string condition = ReadString(
                            record, 1);

                        int sequence = MsiRecordGetInteger(
                            record, 2);

                        results.Add(
                            new CustomActionSequenceInfo
                            {
                                TableName = tableName,
                                Condition = condition,
                                Sequence = sequence
                            });
                    }
                    finally
                    {
                        MsiCloseHandle(record);
                    }
                }
            }
            finally
            {
                MsiCloseHandle(view);
            }
        }

        return results;
    }

    // MSI 레코드의 문자열 필드 읽기
    private static string ReadString(
        IntPtr record,
        uint field)
    {
        uint bufferSize = 256;

        while (true)
        {
            var buffer = new StringBuilder(
                (int)bufferSize);

            uint actualSize = bufferSize;

            uint status = MsiRecordGetString(
                record,
                field,
                buffer,
                ref actualSize);

            if (status == 0)
                return buffer.ToString();

            if (status == 234)
            {
                bufferSize = actualSize + 1;
                continue;
            }

            throw new Exception(
                $"문자열 읽기 실패: {status}");
        }
    }
}
