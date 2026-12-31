<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Relations;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Relations\HasMany;

/** @extends HasMany<Model, Model> */
class PasskeyMorphMany extends HasMany
{
    protected string $morphType;

    protected string $morphClass;

    /** @var non-empty-list<string> */
    protected array $ownerTypes;

    /** @param list<string> $ownerTypes */
    public function __construct(
        Builder $query,
        Model $parent,
        string $morphType,
        string $foreignKey,
        string $localKey,
        array $ownerTypes = [],
    ) {
        $this->morphType = $morphType;
        $this->morphClass = $parent->getMorphClass();
        // Reads span every class naming this account; writes record the parent's own.
        $this->ownerTypes = $ownerTypes ?: [$this->morphClass];

        parent::__construct($query, $parent, $foreignKey, $localKey);
    }

    public function addConstraints()
    {
        if (static::$constraints) {
            $this->getRelationQuery()->whereIn($this->morphType, $this->ownerTypes);

            parent::addConstraints();
        }
    }

    public function addEagerConstraints(array $models)
    {
        parent::addEagerConstraints($models);

        $this->getRelationQuery()->whereIn($this->morphType, $this->ownerTypes);
    }

    public function forceCreate(array $attributes = [])
    {
        $attributes[$this->getForeignKeyName()] = $this->getParentKey();
        $attributes[$this->getMorphType()] = $this->morphClass;

        return $this->applyInverseRelationToModel($this->related->forceCreate($attributes));
    }

    /** @param array<array-key, mixed> $values A single row, or a list of rows. */
    public function upsert(array $values, $uniqueBy, $update = null)
    {
        if (! empty($values) && ! is_array(array_first($values))) {
            $values = [$values];
        }

        /** @var array<array-key, array<string, mixed>> $values Normalised to rows just above. */
        foreach ($values as $key => $value) {
            $values[$key][$this->getMorphType()] = $this->morphClass;
        }

        return parent::upsert($values, $uniqueBy, $update);
    }

    public function getRelationExistenceQuery(Builder $query, Builder $parentQuery, $columns = ['*'])
    {
        return parent::getRelationExistenceQuery($query, $parentQuery, $columns)->whereIn(
            $query->qualifyColumn($this->getMorphType()),
            $this->ownerTypes,
        );
    }

    public function getQualifiedMorphType(): string
    {
        return $this->morphType;
    }

    public function getMorphType(): string
    {
        return last(explode('.', $this->morphType));
    }

    public function getMorphClass(): string
    {
        return $this->morphClass;
    }

    protected function setForeignAttributesForCreate(Model $model)
    {
        $model->{$this->getForeignKeyName()} = $this->getParentKey();
        $model->{$this->getMorphType()} = $this->morphClass;

        foreach ($this->getQuery()->pendingAttributes as $key => $value) {
            $attributes ??= $model->getAttributes();

            if (! array_key_exists($key, $attributes)) {
                $model->setAttribute($key, $value);
            }
        }

        $this->applyInverseRelationToModel($model);
    }
}
