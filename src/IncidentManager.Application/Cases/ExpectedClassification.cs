using IncidentManager.Domain.Enums;

namespace IncidentManager.Application.Cases;

/// <summary>
/// The classification a reclassify sheet was opened on, so
/// the save can refuse it when someone else changed the class meanwhile. <see cref="Value"/> is null for a Complex Event
/// (off the ladder); a null <see cref="ExpectedClassification"/>? means the caller states nothing.
/// </summary>
public readonly record struct ExpectedClassification(Classification? Value);
