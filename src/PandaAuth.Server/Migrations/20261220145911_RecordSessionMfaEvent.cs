using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class RecordSessionMfaEvent : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "MfaEventVersion",
                table: "panda_account_browser_sessions",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "MfaMethod",
                table: "panda_account_browser_sessions",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "MfaVerifiedAt",
                table: "panda_account_browser_sessions",
                type: "bigint",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "MfaEventVersion",
                table: "panda_account_browser_sessions");

            migrationBuilder.DropColumn(
                name: "MfaMethod",
                table: "panda_account_browser_sessions");

            migrationBuilder.DropColumn(
                name: "MfaVerifiedAt",
                table: "panda_account_browser_sessions");
        }
    }
}
