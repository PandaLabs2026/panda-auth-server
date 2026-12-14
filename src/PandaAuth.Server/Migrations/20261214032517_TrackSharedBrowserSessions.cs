using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class TrackSharedBrowserSessions : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_account_browser_sessions",
                columns: table => new
                {
                    SessionIdHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    UserId = table.Column<string>(type: "text", nullable: false),
                    SecurityVersion = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    PlatformVersion = table.Column<long>(type: "bigint", nullable: true),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_account_browser_sessions", x => x.SessionIdHash);
                    table.ForeignKey(
                        name: "FK_panda_account_browser_sessions_panda_users_UserId",
                        column: x => x.UserId,
                        principalTable: "panda_users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_account_browser_sessions_ExpiresAt",
                table: "panda_account_browser_sessions",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_panda_account_browser_sessions_UserId_ExpiresAt",
                table: "panda_account_browser_sessions",
                columns: new[] { "UserId", "ExpiresAt" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_account_browser_sessions");
        }
    }
}
