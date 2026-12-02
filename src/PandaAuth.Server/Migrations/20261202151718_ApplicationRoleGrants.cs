using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class ApplicationRoleGrants : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_application_role_grants",
                columns: table => new
                {
                    ApplicationKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    RoleKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    Subject = table.Column<string>(type: "character varying(450)", maxLength: 450, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_application_role_grants", x => new { x.ApplicationKey, x.Subject, x.RoleKey });
                    table.ForeignKey(
                        name: "FK_application_role_grant_role",
                        columns: x => new { x.ApplicationKey, x.RoleKey },
                        principalTable: "panda_application_roles",
                        principalColumns: new[] { "ApplicationKey", "RoleKey" },
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_application_role_grant_subject",
                        column: x => x.Subject,
                        principalTable: "panda_users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_role_grants_ApplicationKey_RoleKey",
                table: "panda_application_role_grants",
                columns: new[] { "ApplicationKey", "RoleKey" });

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_role_grants_Subject",
                table: "panda_application_role_grants",
                column: "Subject");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_application_role_grants");
        }
    }
}
