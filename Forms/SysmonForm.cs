using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

public sealed class SysmonForm : Form
{
    private readonly DataGridView eventGrid;
    private readonly TextBox detailBox;
    private readonly Label countLabel;

    private static readonly Color Background = Color.FromArgb(11, 18, 32);
    private static readonly Color Surface = Color.FromArgb(23, 35, 56);
    private static readonly Color Primary = Color.FromArgb(248, 250, 252);
    private static readonly Color Muted = Color.FromArgb(148, 163, 184);

    public SysmonForm()
    {
        Text = "Sysmon Event Analyzer";
        Size = new Size(1150, 760);
        MinimumSize = new Size(900, 600);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Background;
        ForeColor = Primary;
        Font = new Font("Malgun Gothic", 10);

        var title = new Label
        {
            Text = "Sysmon Process Events",
            Font = new Font("Segoe UI", 21, FontStyle.Bold),
            ForeColor = Primary,
            Location = new Point(25, 20),
            AutoSize = true
        };

        var description = new Label
        {
            Text = "Event ID 1  |  msiexec.exe / powershell.exe",
            ForeColor = Muted,
            Location = new Point(28, 70),
            AutoSize = true
        };

        var refreshButton = new Button
        {
            Text = "이벤트 새로고침",
            Location = new Point(930, 32),
            Size = new Size(175, 42),
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat
        };
        refreshButton.FlatAppearance.BorderSize = 0;
        refreshButton.Click += (_, _) => LoadEvents();

        countLabel = new Label
        {
            Text = "조회 전",
            ForeColor = Muted,
            Location = new Point(28, 110),
            AutoSize = true
        };

        eventGrid = new DataGridView
        {
            Location = new Point(25, 145),
            Size = new Size(1080, 300),
            Anchor = AnchorStyles.Top | AnchorStyles.Left |
                     AnchorStyles.Right,
            BackgroundColor = Surface,
            GridColor = Color.FromArgb(51, 65, 85),
            BorderStyle = BorderStyle.None,
            RowHeadersVisible = false,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            EnableHeadersVisualStyles = false,
            ColumnHeadersHeight = 38
        };

        eventGrid.ColumnHeadersDefaultCellStyle.BackColor =
            Color.FromArgb(30, 41, 59);
        eventGrid.ColumnHeadersDefaultCellStyle.ForeColor = Primary;

        eventGrid.DefaultCellStyle.BackColor = Surface;
        eventGrid.DefaultCellStyle.ForeColor = Primary;
        eventGrid.DefaultCellStyle.SelectionBackColor =
            Color.FromArgb(37, 99, 235);
        eventGrid.DefaultCellStyle.SelectionForeColor = Color.White;

        eventGrid.Columns.Add("Time", "실행 시각");
        eventGrid.Columns.Add("Process", "프로세스");
        eventGrid.Columns.Add("User", "실행 계정");
        eventGrid.Columns.Add("Parent", "부모 프로세스");

        var detailTitle = new Label
        {
            Text = "선택한 이벤트 상세 정보",
            ForeColor = Primary,
            Font = new Font("Malgun Gothic", 12, FontStyle.Bold),
            Location = new Point(25, 465),
            AutoSize = true,
            Anchor = AnchorStyles.Left | AnchorStyles.Bottom
        };

        detailBox = new TextBox
        {
            Location = new Point(25, 500),
            Size = new Size(1080, 195),
            Anchor = AnchorStyles.Left | AnchorStyles.Right |
                     AnchorStyles.Bottom,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 10),
            BackColor = Surface,
            ForeColor = Primary,
            BorderStyle = BorderStyle.FixedSingle
        };

        eventGrid.SelectionChanged += (_, _) => ShowSelectedEvent();

        Controls.AddRange(new Control[]
        {
            title, description, refreshButton, countLabel,
            eventGrid, detailTitle, detailBox
        });

        Shown += (_, _) => LoadEvents();
    }

    private void LoadEvents()
    {
        try
        {
            List<SysmonProcessEvent> events =
                SysmonAnalyzer.GetRecentEvents(200);

            eventGrid.Rows.Clear();

            foreach (var item in events)
            {
                int index = eventGrid.Rows.Add(
                    item.Timestamp.ToString("yyyy-MM-dd HH:mm:ss"),
                    System.IO.Path.GetFileName(item.Image),
                    item.User,
                    System.IO.Path.GetFileName(item.ParentImage));

                eventGrid.Rows[index].Tag = item;
            }

            countLabel.Text =
                $"조회 결과: {events.Count}개  |  최근 Sysmon 프로세스 생성 이벤트 200개 범위";

            if (eventGrid.Rows.Count > 0)
            {
                eventGrid.Rows[0].Selected = true;
                eventGrid.CurrentCell = eventGrid.Rows[0].Cells[0];
                ShowSelectedEvent();
            }
            else
            {
                detailBox.Text = "조건에 일치하는 이벤트가 없습니다.";
            }
        }
        catch (Exception ex)
        {
            countLabel.Text = "조회 실패";
            detailBox.Text = ex.Message;
        }
    }

    private void ShowSelectedEvent()
    {
        if (eventGrid.CurrentRow?.Tag is not SysmonProcessEvent item)
            return;

        detailBox.Text =
            $"Time        : {item.Timestamp:yyyy-MM-dd HH:mm:ss}\r\n" +
            $"Image       : {item.Image}\r\n" +
            $"User        : {item.User}\r\n" +
            $"CommandLine : {item.CommandLine}\r\n" +
            $"ParentImage : {item.ParentImage}\r\n" +
            $"ProcessGuid : {item.ProcessGuid}";
    }
}
