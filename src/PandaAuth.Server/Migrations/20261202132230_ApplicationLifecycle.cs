using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class ApplicationLifecycle : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "Revision",
                table: "panda_registered_applications",
                type: "uuid",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"));

            migrationBuilder.CreateTable(
                name: "panda_application_administrators",
                columns: table => new
                {
                    ApplicationKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    Subject = table.Column<string>(type: "character varying(450)", maxLength: 450, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_application_administrators", x => new { x.ApplicationKey, x.Subject });
                    table.ForeignKey(
                        name: "FK_panda_application_administrators_panda_registered_applicati~",
                        column: x => x.ApplicationKey,
                        principalTable: "panda_registered_applications",
                        principalColumn: "Key",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_panda_application_administrators_panda_users_Subject",
                        column: x => x.Subject,
                        principalTable: "panda_users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.AddCheckConstraint(
                name: "CK_registered_application_status",
                table: "panda_registered_applications",
                sql: " \"Status\" IN ('draft', 'enabled', 'disabled') ");

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_administrators_Subject",
                table: "panda_application_administrators",
                column: "Subject");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_application_administrators");

            migrationBuilder.DropCheckConstraint(
                name: "CK_registered_application_status",
                table: "panda_registered_applications");

            migrationBuilder.DropColumn(
                name: "Revision",
                table: "panda_registered_applications");
        }
    }
}
