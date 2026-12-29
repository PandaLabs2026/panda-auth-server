using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class NewEnvironmentNoticeRecovery : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_new_environment_notices",
                columns: table => new
                {
                    EventId = table.Column<Guid>(type: "uuid", nullable: false),
                    SecurityEventId = table.Column<long>(type: "bigint", nullable: false),
                    ProtectedRecipient = table.Column<string>(type: "text", nullable: true),
                    Language = table.Column<string>(type: "character varying(5)", maxLength: 5, nullable: true),
                    AvailableAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Lease = table.Column<Guid>(type: "uuid", nullable: true),
                    Accepted = table.Column<bool>(type: "boolean", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_new_environment_notices", x => x.EventId);
                    table.ForeignKey(
                        name: "FK_panda_new_environment_notices_panda_security_events_Securit~",
                        column: x => x.SecurityEventId,
                        principalTable: "panda_security_events",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_new_environment_notices_AvailableAt_EventId",
                table: "panda_new_environment_notices",
                columns: new[] { "AvailableAt", "EventId" },
                filter: "\"AvailableAt\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_panda_new_environment_notices_SecurityEventId",
                table: "panda_new_environment_notices",
                column: "SecurityEventId",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_new_environment_notices");
        }
    }
}
