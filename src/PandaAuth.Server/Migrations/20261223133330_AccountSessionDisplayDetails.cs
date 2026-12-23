using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class AccountSessionDisplayDetails : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "BrowserCategory",
                table: "panda_account_browser_sessions",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "FirstSignedInAt",
                table: "panda_account_browser_sessions",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastValidatedAt",
                table: "panda_account_browser_sessions",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "SystemCategory",
                table: "panda_account_browser_sessions",
                type: "integer",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "BrowserCategory",
                table: "panda_account_browser_sessions");

            migrationBuilder.DropColumn(
                name: "FirstSignedInAt",
                table: "panda_account_browser_sessions");

            migrationBuilder.DropColumn(
                name: "LastValidatedAt",
                table: "panda_account_browser_sessions");

            migrationBuilder.DropColumn(
                name: "SystemCategory",
                table: "panda_account_browser_sessions");
        }
    }
}
