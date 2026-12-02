using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class ApplicationBindings : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_application_bindings",
                columns: table => new
                {
                    Kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Identifier = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    ApplicationKey = table.Column<string>(type: "character varying(63)", maxLength: 63, nullable: false),
                    ClientRecordId = table.Column<string>(type: "text", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_application_bindings", x => new { x.Kind, x.Identifier });
                    table.CheckConstraint("CK_application_binding_kind", "(\"Kind\" = 'client' AND \"ClientRecordId\" IS NOT NULL)\nOR (\"Kind\" = 'resource' AND \"ClientRecordId\" IS NULL)");
                    table.ForeignKey(
                        name: "FK_panda_application_bindings_panda_registered_applications_Ap~",
                        column: x => x.ApplicationKey,
                        principalTable: "panda_registered_applications",
                        principalColumn: "Key",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_application_bindings_ApplicationKey",
                table: "panda_application_bindings",
                column: "ApplicationKey");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_application_bindings");
        }
    }
}
