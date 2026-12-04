using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddTenantApplicationAdminOperations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_tenant_application_admin_operations",
                columns: table => new
                {
                    Tenant = table.Column<string>(type: "character varying(5)", maxLength: 5, nullable: false),
                    OperationId = table.Column<Guid>(type: "uuid", nullable: false),
                    InstanceKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Subject = table.Column<string>(type: "character varying(450)", maxLength: 450, nullable: false),
                    ActorSubject = table.Column<string>(type: "character varying(450)", maxLength: 450, nullable: false),
                    Revision = table.Column<long>(type: "bigint", nullable: false),
                    Active = table.Column<bool>(type: "boolean", nullable: false),
                    QualificationId = table.Column<Guid>(type: "uuid", nullable: true),
                    OccurredAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_tenant_application_admin_operations", x => new { x.Tenant, x.OperationId });
                    table.CheckConstraint("CK_application_admin_qualification", "\"Active\" = (\"QualificationId\" IS NOT NULL)");
                    table.CheckConstraint("CK_application_admin_revision", "\"Revision\" > 0");
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_tenant_application_admin_operations_Tenant_InstanceKe~",
                table: "panda_tenant_application_admin_operations",
                columns: new[] { "Tenant", "InstanceKey", "Subject", "Revision" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "panda_tenant_application_admin_operations");
        }
    }
}
