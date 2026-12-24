using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class PublicProfileLanguage : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Language",
                table: "panda_user_profiles",
                type: "character varying(5)",
                maxLength: 5,
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "CK_profile_language",
                table: "panda_user_profiles",
                sql: "\"Language\" IN ('zh-CN', 'en')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_profile_language",
                table: "panda_user_profiles");

            migrationBuilder.DropColumn(
                name: "Language",
                table: "panda_user_profiles");
        }
    }
}
