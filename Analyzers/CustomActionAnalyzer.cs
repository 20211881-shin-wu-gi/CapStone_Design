using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace MSIRiskAnalyzer;

// MSI CustomAction 정보를 저장하는 데이터 모델
public sealed class CustomActionInfo
{
    public string Action { get; set; } = "";
    public int Type { get; set; }
    public string Source { get; set; } = "";
    public string Target { get; set; } = "";
    public string Condition { get; set; } = "";
}

// MSI CustomAction 테이블 추출 담당
public static class CustomActionAnalyzer
{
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

                // 더 이상 가져올 레코드가 없는 경우
                if (status == 259)
                    break;

                if (status != 0)
                    throw new Exception(
                        $"CustomAction 결과 조회 실패: {status}");

                try
                {
                    string action = ReadString(record, 1);
                    int type = MsiRecordGetInteger(record, 2);
                    string source = ReadString(record, 3);
                    string target = ReadString(record, 4);

                    actions.Add(new CustomActionInfo
                    {
                        Action = action,
                        Type = type,
                        Source = source,
                        Target = target,
                        Condition = ReadCondition(
                            database,
                            action)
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

    
    // MSI 레코드의 문자열 필드 읽기
    private static string ReadString(
        IntPtr record,
        uint field)
    {
        // 충분한 초기 버퍼 크기 지정
        uint bufferSize = 256;

        while (true)
        {
            var buffer = new StringBuilder(
                (int)bufferSize);

            // API에 실제 버퍼 크기를 전달
            uint actualSize = bufferSize;

            uint status = MsiRecordGetString(
                record,
                field,
                buffer,
                ref actualSize);

            // 문자열 읽기 성공
            if (status == 0)
                return buffer.ToString();

            // 버퍼 부족 시 필요한 크기로 확장
            if (status == 234)
            {
                bufferSize = actualSize + 1;
                continue;
            }

            throw new Exception(
                $"문자열 읽기 실패: {status}");
        }
    }

    // InstallExecuteSequence에서 실행 조건 조회
    private static string ReadCondition(
        IntPtr database,
        string action)
    {
        string escapedAction = action.Replace("'", "''");

        string query =
            "SELECT `Condition` FROM `InstallExecuteSequence` " +
            $"WHERE `Action`='{escapedAction}'";

        uint status = MsiDatabaseOpenView(
            database,
            query,
            out IntPtr view);

        if (status != 0)
            return "(not found)";

        try
        {
            status = MsiViewExecute(
                view,
                IntPtr.Zero);

            if (status != 0)
                return "(query failed)";

            status = MsiViewFetch(
                view,
                out IntPtr record);

            if (status == 259)
                return "(not found)";

            if (status != 0)
                return "(fetch failed)";

            try
            {
                return ReadString(record, 1);
            }
            finally
            {
                MsiCloseHandle(record);
            }
        }
        finally
        {
            MsiCloseHandle(view);
        }
    }
}
