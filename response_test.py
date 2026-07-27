from types import SimpleNamespace

from response.playbooks import PlaybookEngine


def main():

    # Create the playbook engine
    playbook = PlaybookEngine()

    # Create a fake incident
    incident = SimpleNamespace(

        severity="CRITICAL",

        source_ip="192.168.1.100",

        honeypot="SSH",

        hostname="WIN-TEST-PC"

    )

    print("\n===== Incident =====")
    print(vars(incident))

    print("\n===== Executing Playbook =====")

    playbook.execute(
        incident.severity,
        incident
    )

    print("\n===== Statistics =====")

    print(playbook.statistics())

    print("\n===== Health Check =====")

    print(playbook.health_check())

    print("\n===== Summary =====")

    playbook.print_summary()


if __name__ == "__main__":
    main()
    