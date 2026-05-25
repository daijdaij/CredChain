// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/AccessControl.sol";

interface ICredentialRegistry {
    function credentialExists(address student) external view returns (bool);
}

contract CredentialRegistry is AccessControl {
    bytes32 public constant UNIVERSITY_ROLE = keccak256("UNIVERSITY_ROLE");

    struct Credential {
        address student;
        address issuer;
        bytes32 credentialHash;
        string credentialType;
        uint256 issuedAt;
        bool exists;
    }

    mapping(address => Credential) private credentials;
    mapping(address => mapping(address => bool)) private sharedAccess;

    event CredentialIssued(
        address indexed student,
        address indexed issuer,
        bytes32 credentialHash,
        string credentialType,
        uint256 issuedAt
    );

    event CredentialShared(
        address indexed student,
        address indexed employer,
        uint256 sharedAt
    );

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    function grantUniversityRole(address university) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _grantRole(UNIVERSITY_ROLE, university);
    }

    function issueCredential(
        address student,
        bytes32 credentialHash,
        string calldata credentialType
    ) external onlyRole(UNIVERSITY_ROLE) {
        require(student != address(0), "Invalid student address");
        require(credentialHash != bytes32(0), "Invalid credential hash");
        require(bytes(credentialType).length > 0, "Credential type required");

        credentials[student] = Credential({
            student: student,
            issuer: msg.sender,
            credentialHash: credentialHash,
            credentialType: credentialType,
            issuedAt: block.timestamp,
            exists: true
        });

        emit CredentialIssued(
            student,
            msg.sender,
            credentialHash,
            credentialType,
            block.timestamp
        );
    }

    function getCredential(address student) external view returns (Credential memory) {
        require(credentials[student].exists, "Credential does not exist");
        require(
            msg.sender == student ||
            hasRole(UNIVERSITY_ROLE, msg.sender) ||
            sharedAccess[student][msg.sender],
            "Not authorised to view credential"
        );

        return credentials[student];
    }

    function shareCredential(address employer, address student) external {
        require(student != address(0), "Invalid student address");
        require(employer != address(0), "Invalid employer address");
        require(credentials[student].exists, "Credential does not exist");
        require(msg.sender == student, "Only the student can share");

        sharedAccess[student][employer] = true;

        emit CredentialShared(student, employer, block.timestamp);
    }

    function hasSharedAccess(address student, address employer) external view returns (bool) {
        return sharedAccess[student][employer];
    }

    function credentialExists(address student) external view returns (bool) {
        return credentials[student].exists;
    }
}

contract CredentialRevocation is AccessControl {
    bytes32 public constant UNIVERSITY_ROLE = keccak256("UNIVERSITY_ROLE");

    ICredentialRegistry public registry;

    struct Revocation {
        bool revoked;
        string reason;
        uint256 revokedAt;
        address revokedBy;
    }

    mapping(address => Revocation) private revocations;

    event CredentialRevoked(
        address indexed student,
        address indexed revokedBy,
        string reason,
        uint256 revokedAt
    );

    constructor(address registryAddress) {
        require(registryAddress != address(0), "Invalid registry address");
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        registry = ICredentialRegistry(registryAddress);
    }

    function grantUniversityRole(address university) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _grantRole(UNIVERSITY_ROLE, university);
    }

    function verifyCredential(address student) external view returns (bool) {
        return registry.credentialExists(student) && !revocations[student].revoked;
    }

    function revokeCredential(address student, string calldata reason)
        external
        onlyRole(UNIVERSITY_ROLE)
    {
        require(student != address(0), "Invalid student address");
        require(registry.credentialExists(student), "Credential does not exist");
        require(!revocations[student].revoked, "Credential already revoked");
        require(bytes(reason).length > 0, "Reason required");

        revocations[student] = Revocation({
            revoked: true,
            reason: reason,
            revokedAt: block.timestamp,
            revokedBy: msg.sender
        });

        emit CredentialRevoked(student, msg.sender, reason, block.timestamp);
    }

    function getRevocation(address student) external view returns (Revocation memory) {
        return revocations[student];
    }
}