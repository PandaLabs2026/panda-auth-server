using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class ApplicationRoleCatalog : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_panda_application_bindings_ApplicationKey",
                table: "panda_application_bindings");

            migrationBuilder.AddUniqueConstraint(
                name: "AK_panda_application_bindings_ApplicationKey_Kind_Identifier",
                table: "panda_application_bindings",
                columns: new[] { "ApplicationKey", "Kind", "Identifier" });

            migrationBuilder.CreateTable(
                name: "panda_application_roles",
                columns: table => new
                {
                    ApplicationKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    RoleKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    DisplayName = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Protected = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_application_roles", x => new { x.ApplicationKey, x.RoleKey });
                    table.ForeignKey(
                        name: "FK_panda_application_roles_panda_registered_applications_Appli~",
                        column: x => x.ApplicationKey,
                        principalTable: "panda_registered_applications",
                        principalColumn: "Key",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "panda_application_role_delegations",
                columns: table => new
                {
                    ApplicationKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    Subject = table.Column<string>(type: "character varying(450)", maxLength: 450, nullable: false),
                    RoleKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_application_role_delegations", x => new { x.ApplicationKey, x.Subject, x.RoleKey });
                    table.ForeignKey(
                        name: "FK_panda_application_role_delegations_panda_application_admini~",
                        columns: x => new { x.ApplicationKey, x.Subject },
                        principalTable: "panda_application_administrators",
                        principalColumns: new[] { "ApplicationKey", "Subject" },
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_panda_application_role_delegations_panda_application_roles_~",
                        columns: x => new { x.ApplicationKey, x.RoleKey },
                        principalTable: "panda_application_roles",
                        principalColumns: new[] { "ApplicationKey", "RoleKey" },
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "panda_application_role_resources",
                columns: table => new
                {
                    ApplicationKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    RoleKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    Audience = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    Kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_application_role_resources", x => new { x.ApplicationKey, x.RoleKey, x.Audience });
                    table.CheckConstraint("CK_application_role_resource_kind", " \"Kind\" = 'resource' ");
                    table.ForeignKey(
                        name: "FK_application_role_resource_binding",
                        columns: x => new { x.ApplicationKey, x.Kind, x.Audience },
                        principalTable: "panda_application_bindings",
                        principalColumns: new[] { "ApplicationKey", "Kind", "Identifier" },
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_panda_application_role_resources_panda_application_roles_Ap~",
                        columns: x => new { x.ApplicationKey, x.RoleKey },
                        principalTable: "panda_application_roles",
                        principalColumns: new[] { "ApplicationKey", "RoleKey" },
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_role_delegations_ApplicationKey_RoleKey",
                table: "panda_application_role_delegations",
                columns: new[] { "ApplicationKey", "RoleKey" });

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_role_resources_ApplicationKey_Kind_Audien~",
                table: "panda_application_role_resources",
                columns: new[] { "ApplicationKey", "Kind", "Audience" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_application_role_delegations");

            migrationBuilder.DropTable(
                name: "panda_application_role_resources");

            migrationBuilder.DropTable(
                name: "panda_application_roles");

            migrationBuilder.DropUniqueConstraint(
                name: "AK_panda_application_bindings_ApplicationKey_Kind_Identifier",
                table: "panda_application_bindings");

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_bindings_ApplicationKey",
                table: "panda_application_bindings",
                column: "ApplicationKey");
        }
    }
}
