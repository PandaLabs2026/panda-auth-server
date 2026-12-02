using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class ApplicationRoleQualifications : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "QualificationId",
                table: "panda_application_role_grants",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "QualificationProvider",
                table: "panda_application_role_grants",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "CK_application_role_grant_qualification",
                table: "panda_application_role_grants",
                sql: " (\"QualificationId\" IS NULL) = (\"QualificationProvider\" IS NULL) ");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_application_role_grant_qualification",
                table: "panda_application_role_grants");

            migrationBuilder.DropColumn(
                name: "QualificationId",
                table: "panda_application_role_grants");

            migrationBuilder.DropColumn(
                name: "QualificationProvider",
                table: "panda_application_role_grants");
        }
    }
}
